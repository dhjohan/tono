//! Membrane Wasmtime daemon.
//!
//! One process runs one approved JavaScript scenario inside the pinned QuickJS-WASI
//! reactor under Wasmtime. The daemon does not decide capabilities: every
//! `membraneRequest` call crosses a bounded newline-JSON bridge to the Node supervisor.
//! Fuel, epoch interrupts, memory limits, and process death are the daemon's resource
//! boundary. This is not an OS sandbox and not a Tier 2 implementation.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasmtime::{
    Caller, Config, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};

const MEMORY_LIMIT_MAX_BYTES: u64 = 536_870_912;
const FUEL_MAX: u64 = 1_000_000_000;
const INITIAL_SETUP_FUEL: u64 = 1_000_000_000;
const MAX_GUEST_PAYLOAD_BYTES: usize = 65_536;
const MAX_PROTOCOL_LINE_BYTES: usize = 256 * 1024;
const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_NOSYS: i32 = 52;

#[derive(Debug)]
struct DaemonArgs {
    runtime_path: String,
    runtime_sha256: String,
    guest_path: String,
    guest_sha256: String,
    memory_bytes: u64,
    fuel: u64,
    timeout_ms: u64,
    baseline: bool,
    persistent: bool,
}

struct HostState {
    limits: StoreLimits,
    input: BufReader<io::Stdin>,
    next_call_id: u64,
    rng_state: u64,
}

// One process-wide watchdog for epoch interrupts. The epoch deadline is the
// guest's only wall-clock boundary, so a stale increment must never land in the
// next invocation: the deadline is stored here, cleared when the invocation
// ends, and the increment happens under the same lock that arms and disarms,
// which makes incrementing for an expired deadline and arming the next one
// mutually exclusive. One thread serves the whole daemon instead of one thread
// per invocation.
struct WatchdogState {
    deadline: Option<Instant>,
    shutdown: bool,
}

struct Watchdog {
    state: Mutex<WatchdogState>,
    condvar: Condvar,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Watchdog {
    fn spawn(engine: Engine) -> Arc<Self> {
        let watchdog = Arc::new(Watchdog {
            state: Mutex::new(WatchdogState {
                deadline: None,
                shutdown: false,
            }),
            condvar: Condvar::new(),
            handle: Mutex::new(None),
        });
        let worker = Arc::clone(&watchdog);
        let handle = std::thread::spawn(move || {
            let mut guard = worker
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            loop {
                if guard.shutdown {
                    return;
                }
                match guard.deadline {
                    Some(deadline) => {
                        let now = Instant::now();
                        if now >= deadline {
                            // Holding the lock across the increment and the
                            // deadline reset is what prevents a stale fire.
                            engine.increment_epoch();
                            guard.deadline = None;
                            continue;
                        }
                        let wait = deadline - now;
                        let (next, _timeout) = worker
                            .condvar
                            .wait_timeout(guard, wait)
                            .unwrap_or_else(|error| error.into_inner());
                        guard = next;
                    }
                    None => {
                        guard = worker
                            .condvar
                            .wait(guard)
                            .unwrap_or_else(|error| error.into_inner());
                    }
                }
            }
        });
        if let Ok(mut slot) = watchdog.handle.lock() {
            *slot = Some(handle);
        }
        watchdog
    }

    fn arm(&self, timeout: Duration) {
        let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
        guard.deadline = Some(Instant::now() + timeout);
        drop(guard);
        self.condvar.notify_one();
    }

    fn disarm(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
        guard.deadline = None;
        drop(guard);
        self.condvar.notify_one();
    }

    fn shutdown(&self) {
        {
            let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
            guard.shutdown = true;
            guard.deadline = None;
        }
        self.condvar.notify_all();
        if let Ok(mut slot) = self.handle.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

fn fail(message: &str) -> ! {
    let _ = writeln!(
        io::stdout(),
        "{}",
        json!({"type": "init_error", "message": message})
    );
    let _ = io::stdout().flush();
    std::process::exit(1);
}

/// Serialize one newline-delimited protocol message. `serde_json` leaves U+2028
/// and U+2029 unescaped, but JavaScript line readers (for example Node 24's
/// `readline`) treat those code points as line terminators, so a guest string
/// containing them would otherwise split one protocol line into two. Escaping
/// them keeps each message on exactly one physical line without changing its
/// decoded JSON value.
fn serialize_protocol_message(message: &Value) -> Option<String> {
    serde_json::to_string(message).ok().map(|text| {
        text.replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    })
}

fn write_message(message: Value) {
    let Some(serialized) = serialize_protocol_message(&message) else {
        std::process::exit(1);
    };
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "{serialized}").is_err() || stdout.flush().is_err() {
        std::process::exit(1);
    }
}

fn parse_args() -> DaemonArgs {
    let mut runtime_path = None;
    let mut runtime_sha256 = None;
    let mut guest_path = None;
    let mut guest_sha256 = None;
    let mut memory_bytes = None;
    let mut fuel = None;
    let mut timeout_ms = None;
    let mut baseline = false;
    let mut persistent = false;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--baseline" => baseline = true,
            "--persistent" => persistent = true,
            "--runtime" => runtime_path = args.next(),
            "--runtime-sha256" => runtime_sha256 = args.next(),
            "--guest" => guest_path = args.next(),
            "--guest-sha256" => guest_sha256 = args.next(),
            "--memory-bytes" => memory_bytes = args.next().and_then(|v| v.parse::<u64>().ok()),
            "--fuel" => fuel = args.next().and_then(|v| v.parse::<u64>().ok()),
            "--timeout-ms" => timeout_ms = args.next().and_then(|v| v.parse::<u64>().ok()),
            _ => fail("unsupported daemon argument"),
        }
    }
    let memory_bytes = memory_bytes.unwrap_or(0);
    let fuel = fuel.unwrap_or(0);
    let timeout_ms = timeout_ms.unwrap_or(0);
    if runtime_path.is_none()
        || runtime_sha256.is_none()
        || guest_path.is_none()
        || guest_sha256.is_none()
    {
        fail("missing daemon identity arguments");
    }
    if !(1..=MEMORY_LIMIT_MAX_BYTES).contains(&memory_bytes)
        || !(1..=FUEL_MAX).contains(&fuel)
        || !(1..=60_000).contains(&timeout_ms)
    {
        fail("daemon limit is out of range");
    }
    DaemonArgs {
        runtime_path: runtime_path.unwrap(),
        runtime_sha256: runtime_sha256.unwrap(),
        guest_path: guest_path.unwrap(),
        guest_sha256: guest_sha256.unwrap(),
        memory_bytes,
        fuel,
        timeout_ms,
        baseline,
        persistent,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn js_string_literal(value: &str) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn classify_trap_error(error: &str) -> &'static str {
    let message = error.to_lowercase();
    if message.contains("fuel") {
        "fuel"
    } else if message.contains("epoch") || message.contains("interrupt") {
        "deadline"
    } else if message.contains("memory") || message.contains("limit") {
        "memory"
    } else {
        "backend"
    }
}

fn read_verified_file(path: &str, expected: &str) -> Vec<u8> {
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        fail("invalid expected digest");
    }
    let bytes = match fs::read(path) {
        Ok(value) => value,
        Err(_) => fail("artifact could not be read"),
    };
    if sha256_hex(&bytes) != expected {
        fail("artifact digest mismatch");
    }
    bytes
}

fn memory(caller: &mut Caller<'_, HostState>) -> Option<Memory> {
    caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
}

fn write_memory(caller: &mut Caller<'_, HostState>, ptr: i32, bytes: &[u8]) -> bool {
    let Some(memory) = memory(caller) else {
        return false;
    };
    let start = ptr as usize;
    let data = memory.data_mut(caller);
    let Some(end) = start.checked_add(bytes.len()) else {
        return false;
    };
    if end > data.len() {
        return false;
    }
    data[start..end].copy_from_slice(bytes);
    true
}

fn read_memory(caller: &mut Caller<'_, HostState>, ptr: i32, len: usize) -> Option<Vec<u8>> {
    let memory = memory(caller)?;
    let start = ptr as usize;
    let end = start.checked_add(len)?;
    let data = memory.data(caller);
    if end > data.len() {
        return None;
    }
    Some(data[start..end].to_vec())
}

fn wasm_malloc(caller: &mut Caller<'_, HostState>, size: usize) -> Option<i32> {
    let func = caller.get_export("wasm_malloc")?.into_func()?;
    let typed = func.typed::<i32, i32>(&caller).ok()?;
    let ptr = typed.call(&mut *caller, size as i32).ok()?;
    (ptr > 0).then_some(ptr)
}

fn wasm_free(caller: &mut Caller<'_, HostState>, ptr: i32) {
    let Some(func) = caller
        .get_export("wasm_free")
        .and_then(|export| export.into_func())
    else {
        return;
    };
    if let Ok(typed) = func.typed::<i32, ()>(&caller) {
        let _ = typed.call(&mut *caller, ptr);
    }
}

fn write_guest_bytes(
    caller: &mut Caller<'_, HostState>,
    bytes: &[u8],
    null_terminated: bool,
) -> Option<i32> {
    let total = bytes.len().checked_add(usize::from(null_terminated))?;
    let ptr = wasm_malloc(caller, total)?;
    let mut owned = Vec::with_capacity(total);
    owned.extend_from_slice(bytes);
    if null_terminated {
        owned.push(0);
    }
    if !write_memory(caller, ptr, &owned) {
        wasm_free(caller, ptr);
        return None;
    }
    Some(ptr)
}

fn qjs_free_value(caller: &mut Caller<'_, HostState>, ptr: i32) {
    if ptr == 0 {
        return;
    }
    let Some(func) = caller
        .get_export("qjs_free_value")
        .and_then(|export| export.into_func())
    else {
        return;
    };
    if let Ok(typed) = func.typed::<i32, ()>(&caller) {
        let _ = typed.call(&mut *caller, ptr);
    }
}

fn qjs_is_string(caller: &mut Caller<'_, HostState>, ptr: i32) -> bool {
    caller
        .get_export("qjs_is_string")
        .and_then(|export| export.into_func())
        .and_then(|func| func.typed::<i32, i32>(&caller).ok())
        .and_then(|typed| typed.call(&mut *caller, ptr).ok())
        .is_some_and(|value| value != 0)
}

fn read_guest_string(caller: &mut Caller<'_, HostState>, ptr: i32) -> Option<String> {
    if !qjs_is_string(caller, ptr) {
        return None;
    }
    let len_ptr = wasm_malloc(caller, 4)?;
    let string_func = caller
        .get_export("qjs_get_string_len")
        .and_then(|export| export.into_func())?;
    let string_typed = string_func.typed::<(i32, i32), i32>(&caller).ok()?;
    let cstr_ptr = match string_typed.call(&mut *caller, (ptr, len_ptr)) {
        Ok(value) if value > 0 => value,
        _ => {
            wasm_free(caller, len_ptr);
            return None;
        }
    };
    let len_bytes = read_memory(caller, len_ptr, 4)?;
    let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let bytes = read_memory(caller, cstr_ptr, len)?;
    if let Some(func) = caller
        .get_export("qjs_free_cstring")
        .and_then(|export| export.into_func())
        && let Ok(typed) = func.typed::<i32, ()>(&caller)
    {
        let _ = typed.call(&mut *caller, cstr_ptr);
    }
    wasm_free(caller, len_ptr);
    String::from_utf8(bytes).ok()
}

fn new_guest_string(caller: &mut Caller<'_, HostState>, text: &str) -> Option<i32> {
    let ptr = write_guest_bytes(caller, text.as_bytes(), true)?;
    let new_string = caller
        .get_export("qjs_new_string")
        .and_then(|export| export.into_func());
    let Some(func) = new_string else {
        wasm_free(caller, ptr);
        return None;
    };
    let typed = func.typed::<(i32, i32), i32>(&caller).ok()?;
    let value = typed.call(&mut *caller, (ptr, text.len() as i32)).ok();
    wasm_free(caller, ptr);
    value.filter(|value| *value > 0)
}

fn read_guest_string_from_store(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    ptr: i32,
) -> Option<String> {
    let is_string = instance
        .get_typed_func::<i32, i32>(&mut *store, "qjs_is_string")
        .ok()?
        .call(&mut *store, ptr)
        .ok()?;
    if is_string == 0 {
        return None;
    }
    let malloc = instance
        .get_typed_func::<i32, i32>(&mut *store, "wasm_malloc")
        .ok()?;
    let len_ptr = malloc.call(&mut *store, 4).ok()?;
    let get_string = instance
        .get_typed_func::<(i32, i32), i32>(&mut *store, "qjs_get_string_len")
        .ok()?;
    let cstr_ptr = get_string.call(&mut *store, (ptr, len_ptr)).ok()?;
    if cstr_ptr <= 0 {
        return None;
    }
    let mem = instance.get_memory(&mut *store, "memory")?;
    let data = mem.data(&*store);
    let len_start = len_ptr as usize;
    if len_start + 4 > data.len() {
        return None;
    }
    let len = u32::from_le_bytes([
        data[len_start],
        data[len_start + 1],
        data[len_start + 2],
        data[len_start + 3],
    ]) as usize;
    let start = cstr_ptr as usize;
    if start + len > data.len() {
        return None;
    }
    let bytes = data[start..start + len].to_vec();
    let free_cstring = instance
        .get_typed_func::<i32, ()>(&mut *store, "qjs_free_cstring")
        .ok()?;
    let _ = free_cstring.call(&mut *store, cstr_ptr);
    let wasm_free = instance
        .get_typed_func::<i32, ()>(&mut *store, "wasm_free")
        .ok()?;
    let _ = wasm_free.call(&mut *store, len_ptr);
    String::from_utf8(bytes).ok()
}

fn read_message_property(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    exception_ptr: i32,
) -> Option<String> {
    let malloc = instance
        .get_typed_func::<i32, i32>(&mut *store, "wasm_malloc")
        .ok()?;
    let name_ptr = malloc.call(&mut *store, 8).ok()?;
    if name_ptr <= 0 {
        return None;
    }
    let mem = instance.get_memory(&mut *store, "memory")?;
    {
        let data = mem.data_mut(&mut *store);
        let start = name_ptr as usize;
        data[start..start + 8].copy_from_slice(b"message\0");
    }
    let get_prop = instance
        .get_typed_func::<(i32, i32), i32>(&mut *store, "qjs_get_prop_string")
        .ok();
    let prop_ptr = get_prop
        .and_then(|function| function.call(&mut *store, (exception_ptr, name_ptr)).ok())
        .unwrap_or(0);
    let message = if prop_ptr > 0 {
        let value = read_guest_string_from_store(store, instance, prop_ptr);
        let _ = qjs_free_export(store, instance, prop_ptr);
        value
    } else {
        None
    };
    if let Ok(wasm_free) = instance.get_typed_func::<i32, ()>(&mut *store, "wasm_free") {
        let _ = wasm_free.call(&mut *store, name_ptr);
    }
    message
}

fn exception_message(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
) -> Option<String> {
    let get_exception = instance
        .get_typed_func::<(), i32>(&mut *store, "qjs_get_exception")
        .ok()?;
    let exception_ptr = get_exception.call(&mut *store, ()).ok()?;
    if exception_ptr <= 0 {
        return None;
    }
    let mut message = read_guest_string_from_store(store, instance, exception_ptr);
    if message.is_none() {
        message = read_message_property(store, instance, exception_ptr);
    }
    let _ = qjs_free_export(store, instance, exception_ptr);
    message
}

fn write_store_bytes(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    bytes: &[u8],
) -> Option<i32> {
    let malloc = instance
        .get_typed_func::<i32, i32>(&mut *store, "wasm_malloc")
        .ok()?;
    let total = bytes.len().checked_add(1)?;
    let ptr = malloc.call(&mut *store, total as i32).ok()?;
    if ptr <= 0 {
        return None;
    }
    let mem = instance.get_memory(&mut *store, "memory")?;
    let data = mem.data_mut(&mut *store);
    let start = ptr as usize;
    if start + total > data.len() {
        return None;
    }
    data[start..start + bytes.len()].copy_from_slice(bytes);
    data[start + bytes.len()] = 0;
    Some(ptr)
}

/**
 * Evaluate one internal call expression in the live guest context. The result is an
 * owned QuickJS value pointer that the caller must free; `Err` carries the raw failure
 * description so the caller can classify the trap (fuel, deadline, memory, backend).
 * The instance is terminal either way. The diagnostic string is never sent to the
 * guest; callers only forward a fixed trap-class keyword to the host.
 */
fn eval_store_script(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    script: &str,
    filename: &str,
) -> Result<i32, String> {
    let source_ptr = write_store_bytes(store, instance, script.as_bytes())
        .ok_or_else(|| "source allocation failed".to_string())?;
    let filename_ptr = write_store_bytes(store, instance, filename.as_bytes())
        .ok_or_else(|| "filename allocation failed".to_string())?;
    let eval = instance
        .get_typed_func::<(i32, i32, i32, i32), i32>(&mut *store, "qjs_eval")
        .map_err(|_| "qjs_eval export missing".to_string())?;
    let result = eval.call(
        &mut *store,
        (source_ptr, script.len() as i32, filename_ptr, 0),
    );
    if let Ok(wasm_free) = instance.get_typed_func::<i32, ()>(&mut *store, "wasm_free") {
        let _ = wasm_free.call(&mut *store, source_ptr);
        let _ = wasm_free.call(&mut *store, filename_ptr);
    }
    let result_ptr = result.map_err(|error| format!("guest execution trapped: {error:?}"))?;
    if result_ptr <= 0 {
        return Err("guest returned no value".to_string());
    }
    let is_exception = instance
        .get_typed_func::<i32, i32>(&mut *store, "qjs_is_exception")
        .map_err(|_| "qjs_is_exception export missing".to_string())?
        .call(&mut *store, result_ptr)
        .map_err(|_| "exception classification failed".to_string())?;
    if is_exception != 0 {
        // Distinguish an out-of-memory exception (QuickJS reports "out of
        // memory") from an ordinary thrown JS Error: the former is the
        // `memory` trap class the harness expects for memory pressure, the
        // latter stays `backend` so exceptional guest code is not confused
        // with resource exhaustion.
        let is_out_of_memory = exception_message(store, instance)
            .is_some_and(|message| message.to_lowercase().contains("out of memory"));
        let _ = qjs_free_export(store, instance, result_ptr);
        return Err(if is_out_of_memory {
            "guest out of memory".to_string()
        } else {
            "guest exception".to_string()
        });
    }
    Ok(result_ptr)
}

fn invoke_guest_handler(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    watchdog: &Watchdog,
    args: &DaemonArgs,
    method: &str,
    params: &str,
) -> Result<String, String> {
    let result_ptr = if args.baseline {
        store
            .set_fuel(1_000_000_000_000)
            .map_err(|_| "baseline fuel setup failed")?;
        let script = format!(
            "globalThis.membraneHandle({}, {})",
            js_string_literal(method),
            js_string_literal(params)
        );
        eval_store_script(store, instance, &script, "invoke.mjs")
    } else {
        store.set_fuel(args.fuel).map_err(|_| "fuel setup failed")?;
        store.set_epoch_deadline(1);
        watchdog.arm(Duration::from_millis(args.timeout_ms));
        let script = format!(
            "globalThis.membraneHandle({}, {})",
            js_string_literal(method),
            js_string_literal(params)
        );
        let result = eval_store_script(store, instance, &script, "invoke.mjs");
        watchdog.disarm();
        result
    };
    let result_ptr = result_ptr?;
    let text = read_guest_string_from_store(store, instance, result_ptr);
    let _ = qjs_free_export(store, instance, result_ptr);
    let text = text.ok_or_else(|| "guest handler did not return a string".to_string())?;
    if text.len() > MAX_GUEST_PAYLOAD_BYTES {
        // Never put more than the protocol payload bound on the wire, even if
        // the guest produced it.
        return Err("guest invocation result exceeded the payload limit".to_string());
    }
    Ok(text)
}

fn persistent_loop(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    watchdog: &Watchdog,
    args: &DaemonArgs,
) -> Result<(), String> {
    loop {
        let mut line = String::new();
        match store.data_mut().input.read_line(&mut line) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
        if line.len() > MAX_PROTOCOL_LINE_BYTES {
            return Err("persistent command exceeded bound".to_string());
        }
        let command: Value =
            serde_json::from_str(&line).map_err(|_| "persistent command malformed".to_string())?;
        match command.get("type").and_then(Value::as_str) {
            Some("dispose") => return Ok(()),
            Some("invoke") => {
                let id = command.get("id").and_then(Value::as_u64).unwrap_or(0);
                let method = command.get("method").and_then(Value::as_str).unwrap_or("");
                let params = command.get("params").and_then(Value::as_str).unwrap_or("");
                if id == 0
                    || method.is_empty()
                    || method.len() > 128
                    || params.len() > MAX_GUEST_PAYLOAD_BYTES
                {
                    write_message(
                        json!({"type": "invocation_error", "id": id, "code": "E_SCHEMA_INVALID"}),
                    );
                    continue;
                }
                match invoke_guest_handler(store, instance, watchdog, args, method, params) {
                    Ok(result) => {
                        write_message(json!({"type": "invocation", "id": id, "result": result}));
                    }
                    Err(message) => {
                        // Only a fixed trap-class keyword crosses to the host, never the
                        // raw diagnostic, so guest data cannot leak into host logs.
                        let trap_class = classify_trap_error(&message);
                        write_message(json!({
                            "type": "invocation_error",
                            "id": id,
                            "code": "E_TRAP_DESTROYED",
                            "trapClass": trap_class
                        }));
                        return Ok(());
                    }
                }
            }
            _ => return Err("unexpected persistent command".to_string()),
        }
    }
}

fn print_call(call_id: u64, payload: &str) -> io::Result<()> {
    write_message(json!({"type": "call", "id": call_id, "payload": payload}));
    Ok(())
}

fn host_call(
    mut caller: Caller<'_, HostState>,
    name_ptr: i32,
    name_len: i32,
    _this_ptr: i32,
    argc: i32,
    argv_ptr: i32,
) -> i32 {
    if name_len <= 0 || argc != 1 || argv_ptr == 0 {
        return 0;
    }
    let Some(name_bytes) = read_memory(&mut caller, name_ptr, name_len as usize) else {
        return 0;
    };
    if name_bytes.as_slice() != b"membraneRequest" {
        return 0;
    }
    let Some(argv_bytes) = read_memory(&mut caller, argv_ptr, 4) else {
        return 0;
    };
    let arg_ptr = i32::from_le_bytes([argv_bytes[0], argv_bytes[1], argv_bytes[2], argv_bytes[3]]);
    let Some(payload) = read_guest_string(&mut caller, arg_ptr) else {
        return 0;
    };
    if payload.len() > MAX_GUEST_PAYLOAD_BYTES {
        return 0;
    }
    let call_id = caller.data().next_call_id;
    caller.data_mut().next_call_id += 1;
    if print_call(call_id, &payload).is_err() {
        std::process::exit(1);
    }
    let mut line = String::new();
    match caller.data_mut().input.read_line(&mut line) {
        Ok(0) | Err(_) => std::process::exit(1),
        Ok(_) => {}
    }
    if line.len() > MAX_PROTOCOL_LINE_BYTES {
        std::process::exit(1);
    }
    let parsed: Value = match serde_json::from_str(&line) {
        Ok(value) => value,
        Err(_) => std::process::exit(1),
    };
    if parsed.get("type").and_then(Value::as_str) != Some("result")
        || parsed.get("id").and_then(Value::as_u64) != Some(call_id)
    {
        std::process::exit(1);
    }
    let Some(response) = parsed.get("payload").and_then(Value::as_str) else {
        std::process::exit(1);
    };
    new_guest_string(&mut caller, response).unwrap_or(0)
}

fn define_host_imports(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "host_call",
            host_call as fn(Caller<'_, HostState>, i32, i32, i32, i32, i32) -> i32,
        )
        .map_err(|_| "host_call import failed".to_string())?;
    linker
        .func_wrap("env", "host_interrupt", || -> i32 { 0 })
        .map_err(|_| "host_interrupt import failed".to_string())?;
    linker
        .func_wrap(
            "env",
            "host_get_timezone_offset",
            |_hi: i32, _lo: i32| -> i32 { 0 },
        )
        .map_err(|_| "timezone import failed".to_string())?;
    linker
        .func_wrap(
            "env",
            "host_promise_rejection",
            |mut caller: Caller<'_, HostState>, promise: i32, reason: i32, _handled: i32| {
                qjs_free_value(&mut caller, promise);
                qjs_free_value(&mut caller, reason);
            },
        )
        .map_err(|_| "promise import failed".to_string())?;
    linker
        .func_wrap(
            "env",
            "host_module_normalize",
            |_base: i32, _specifier: i32| -> i32 { 0 },
        )
        .map_err(|_| "module normalize import failed".to_string())?;
    linker
        .func_wrap(
            "env",
            "host_module_load",
            |_name: i32, _out_len: i32| -> i32 { 0 },
        )
        .map_err(|_| "module load import failed".to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_time_get",
            |mut caller: Caller<'_, HostState>,
             clock_id: i32,
             _precision: i64,
             out_ptr: i32|
             -> i32 {
                if !(0..=1).contains(&clock_id) {
                    return ERRNO_NOSYS;
                }
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_nanos() as u64;
                if !write_memory(&mut caller, out_ptr, &nanos.to_le_bytes()) {
                    return ERRNO_BADF;
                }
                ERRNO_SUCCESS
            },
        )
        .map_err(|_| "clock import failed".to_string())?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_write",
            |mut caller: Caller<'_, HostState>,
             fd: i32,
             iovs: i32,
             length: i32,
             written_ptr: i32|
             -> i32 {
                if fd != 1 && fd != 2 {
                    return ERRNO_BADF;
                }
                if length < 0 {
                    return ERRNO_BADF;
                }
                let mut total: u32 = 0;
                for index in 0..length {
                    let Some(entry) = read_memory(&mut caller, iovs + index * 8, 8) else {
                        return ERRNO_BADF;
                    };
                    let len = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
                    total = match total.checked_add(len) {
                        Some(value) => value,
                        None => return ERRNO_BADF,
                    };
                }
                if !write_memory(&mut caller, written_ptr, &total.to_le_bytes()) {
                    return ERRNO_BADF;
                }
                ERRNO_SUCCESS
            },
        )
        .map_err(|_| "fd_write import failed".to_string())?;
    linker
        .func_wrap("wasi_snapshot_preview1", "fd_close", |_fd: i32| -> i32 {
            ERRNO_NOSYS
        })
        .map_err(|_| "fd_close import failed".to_string())?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_fdstat_get",
            |mut caller: Caller<'_, HostState>, fd: i32, stat_ptr: i32| -> i32 {
                if fd != 1 && fd != 2 {
                    return ERRNO_BADF;
                }
                let mut stat = [0u8; 24];
                stat[0] = 2;
                if !write_memory(&mut caller, stat_ptr, &stat) {
                    return ERRNO_BADF;
                }
                ERRNO_SUCCESS
            },
        )
        .map_err(|_| "fd_fdstat_get import failed".to_string())?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_seek",
            |_fd: i32, _offset: i64, _whence: i32, _result: i32| -> i32 { ERRNO_NOSYS },
        )
        .map_err(|_| "fd_seek import failed".to_string())?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
                if len < 0 {
                    return ERRNO_BADF;
                }
                let mut bytes = vec![0u8; len as usize];
                let state = &mut caller.data_mut().rng_state;
                for byte in &mut bytes {
                    *state ^= *state << 13;
                    *state ^= *state >> 7;
                    *state ^= *state << 17;
                    *byte = *state as u8;
                }
                if !write_memory(&mut caller, ptr, &bytes) {
                    return ERRNO_BADF;
                }
                ERRNO_SUCCESS
            },
        )
        .map_err(|_| "random_get import failed".to_string())?;
    Ok(())
}

fn install_guest_host_function(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
) -> Result<(), String> {
    let name = b"membraneRequest";
    let malloc_func = instance
        .get_func(&mut *store, "wasm_malloc")
        .ok_or("wasm_malloc export missing")?;
    let malloc = malloc_func
        .typed::<i32, i32>(&*store)
        .map_err(|_| "wasm_malloc signature mismatch".to_string())?;
    let name_ptr = malloc
        .call(&mut *store, name.len() as i32)
        .map_err(|_| "name allocation failed".to_string())?;
    let name_z_ptr = malloc
        .call(&mut *store, (name.len() + 1) as i32)
        .map_err(|_| "name allocation failed".to_string())?;
    if name_ptr <= 0 || name_z_ptr <= 0 {
        return Err("name allocation returned null".to_string());
    }
    let mem = instance
        .get_memory(&mut *store, "memory")
        .ok_or("memory export missing")?;
    {
        let data = mem.data_mut(&mut *store);
        data[name_ptr as usize..name_ptr as usize + name.len()].copy_from_slice(name);
        data[name_z_ptr as usize..name_z_ptr as usize + name.len()].copy_from_slice(name);
        data[name_z_ptr as usize + name.len()] = 0;
    }
    let new_host = instance
        .get_func(&mut *store, "qjs_new_host_function")
        .ok_or("qjs_new_host_function export missing")?
        .typed::<(i32, i32, i32), i32>(&*store)
        .map_err(|_| "qjs_new_host_function signature mismatch".to_string())?;
    let function_ptr = new_host
        .call(&mut *store, (name_ptr, name.len() as i32, 0))
        .map_err(|_| "host function creation failed".to_string())?;
    if function_ptr <= 0 {
        return Err("host function creation returned null".to_string());
    }
    let get_global = instance
        .get_func(&mut *store, "qjs_get_global")
        .ok_or("qjs_get_global export missing")?
        .typed::<(), i32>(&*store)
        .map_err(|_| "qjs_get_global signature mismatch".to_string())?;
    let global_ptr = get_global
        .call(&mut *store, ())
        .map_err(|_| "global lookup failed".to_string())?;
    let set_prop = instance
        .get_func(&mut *store, "qjs_set_prop_string")
        .ok_or("qjs_set_prop_string export missing")?
        .typed::<(i32, i32, i32), i32>(&*store)
        .map_err(|_| "qjs_set_prop_string signature mismatch".to_string())?;
    let status = set_prop
        .call(&mut *store, (global_ptr, name_z_ptr, function_ptr))
        .map_err(|_| "host function installation failed".to_string())?;
    let free = instance
        .get_func(&mut *store, "qjs_free_value")
        .ok_or("qjs_free_value export missing")?
        .typed::<i32, ()>(&*store)
        .map_err(|_| "qjs_free_value signature mismatch".to_string())?;
    let _ = free.call(&mut *store, function_ptr);
    let _ = free.call(&mut *store, global_ptr);
    let wasm_free = instance
        .get_func(&mut *store, "wasm_free")
        .ok_or("wasm_free export missing")?
        .typed::<i32, ()>(&*store)
        .map_err(|_| "wasm_free signature mismatch".to_string())?;
    let _ = wasm_free.call(&mut *store, name_ptr);
    let _ = wasm_free.call(&mut *store, name_z_ptr);
    if status < 0 {
        return Err("host function property installation failed".to_string());
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = parse_args();
    let runtime_bytes = read_verified_file(&args.runtime_path, &args.runtime_sha256);
    let guest_source = read_verified_file(&args.guest_path, &args.guest_sha256);
    let guest_source = String::from_utf8(guest_source)
        .map_err(|_| "guest source is not valid UTF-8".to_string())?;

    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);

    let engine = Engine::new(&config).map_err(|_| "engine initialization failed".to_string())?;
    let module = Module::new(&engine, &runtime_bytes)
        .map_err(|_| "runtime module compilation failed".to_string())?;
    let mut linker = Linker::new(&engine);
    define_host_imports(&mut linker)?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(if args.baseline {
            1024 * 1024 * 1024
        } else {
            args.memory_bytes as usize
        })
        .instances(2)
        .tables(8)
        .build();
    let mut store = Store::new(
        &engine,
        HostState {
            limits,
            input: BufReader::new(io::stdin()),
            next_call_id: 1,
            rng_state: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_nanos() as u64
                | 1,
        },
    );
    store.limiter(|state| &mut state.limits);
    store.set_epoch_deadline(u64::MAX);
    store
        .set_fuel(INITIAL_SETUP_FUEL)
        .map_err(|_| "setup fuel initialization failed".to_string())?;
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|_| "runtime instantiation failed".to_string())?;
    let initialize = instance
        .get_typed_func::<(), ()>(&mut store, "_initialize")
        .map_err(|_| "_initialize export missing".to_string())?;
    initialize
        .call(&mut store, ())
        .map_err(|_| "runtime _initialize failed".to_string())?;
    let qjs_init = instance
        .get_typed_func::<(), i32>(&mut store, "qjs_init")
        .map_err(|_| "qjs_init export missing".to_string())?;
    if qjs_init
        .call(&mut store, ())
        .map_err(|_| "qjs_init trapped".to_string())?
        != 0
    {
        return Err("qjs_init failed".to_string());
    }

    if !args.baseline {
        let set_memory = instance
            .get_typed_func::<(i32,), ()>(&mut store, "qjs_set_memory_limit")
            .map_err(|_| "qjs_set_memory_limit export missing".to_string())?;
        set_memory
            .call(&mut store, (args.memory_bytes as i32,))
            .map_err(|_| "qjs memory limit failed".to_string())?;
    }
    install_guest_host_function(&mut store, &instance)?;

    write_message(json!({
        "type": "ready",
        "runtime": format!("quickjs-wasi@{}", "3.7.1"),
        "quickjs": "0.18.0"
    }));
    let mut run_line = String::new();
    match store.data_mut().input.read_line(&mut run_line) {
        Ok(0) | Err(_) => return Err("run command missing".to_string()),
        Ok(_) => {}
    }
    let run_command: Value =
        serde_json::from_str(&run_line).map_err(|_| "run command malformed".to_string())?;
    if run_command.get("type").and_then(Value::as_str) != Some("run") {
        return Err("unexpected pre-run command".to_string());
    }

    let watchdog = Watchdog::spawn(engine.clone());
    if !args.baseline {
        store
            .set_fuel(args.fuel)
            .map_err(|_| "fuel limit initialization failed".to_string())?;
        store.set_epoch_deadline(1);
        watchdog.arm(Duration::from_millis(args.timeout_ms));
    } else {
        store
            .set_fuel(1_000_000_000_000)
            .map_err(|_| "baseline fuel initialization failed".to_string())?;
    }

    let malloc = instance
        .get_typed_func::<i32, i32>(&mut store, "wasm_malloc")
        .map_err(|_| "wasm_malloc export missing".to_string())?;
    let source_ptr = malloc
        .call(&mut store, guest_source.len() as i32 + 1)
        .map_err(|_| "guest source allocation failed".to_string())?;
    let filename_ptr = malloc
        .call(&mut store, 10)
        .map_err(|_| "filename allocation failed".to_string())?;
    if source_ptr <= 0 || filename_ptr <= 0 {
        return Err("guest source allocation returned null".to_string());
    }
    let mem = instance
        .get_memory(&mut store, "memory")
        .ok_or("memory export missing".to_string())?;
    {
        let data = mem.data_mut(&mut store);
        data[source_ptr as usize..source_ptr as usize + guest_source.len()]
            .copy_from_slice(guest_source.as_bytes());
        data[source_ptr as usize + guest_source.len()] = 0;
        data[filename_ptr as usize..filename_ptr as usize + 10].copy_from_slice(b"guest.mjs\0");
    }
    let wasm_free = instance
        .get_typed_func::<i32, ()>(&mut store, "wasm_free")
        .map_err(|_| "wasm_free export missing".to_string())?;
    let eval = instance
        .get_typed_func::<(i32, i32, i32, i32), i32>(&mut store, "qjs_eval")
        .map_err(|_| "qjs_eval export missing".to_string())?;
    let eval_result = eval.call(
        &mut store,
        (source_ptr, guest_source.len() as i32, filename_ptr, 0),
    );
    let _ = wasm_free.call(&mut store, source_ptr);
    let _ = wasm_free.call(&mut store, filename_ptr);
    watchdog.disarm();

    match eval_result {
        Err(error) => {
            let trap_class = classify_trap_error(&format!("{error:?}"));
            write_message(json!({"type": "trap", "trapClass": trap_class}));
        }
        Ok(result_ptr) => {
            let is_exception = instance
                .get_typed_func::<i32, i32>(&mut store, "qjs_is_exception")
                .map_err(|_| "qjs_is_exception export missing".to_string())?;
            let exception = is_exception
                .call(&mut store, result_ptr)
                .map_err(|_| "exception classification failed".to_string())?
                != 0;
            if exception {
                let message = exception_message(&mut store, &instance);
                let trap_class = if message
                    .as_deref()
                    .is_some_and(|text| text.to_lowercase().contains("out of memory"))
                {
                    "memory"
                } else {
                    "guest"
                };
                let _ = qjs_free_export(&mut store, &instance, result_ptr);
                write_message(json!({"type": "trap", "trapClass": trap_class}));
            } else {
                let _ = qjs_free_export(&mut store, &instance, result_ptr);
                write_message(json!({"type": "complete"}));
                if args.persistent {
                    let result = persistent_loop(&mut store, &instance, &watchdog, &args);
                    watchdog.shutdown();
                    return result;
                }
            }
        }
    }
    watchdog.shutdown();
    Ok(())
}

fn qjs_free_export(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    ptr: i32,
) -> Result<(), String> {
    let free = instance
        .get_typed_func::<i32, ()>(&mut *store, "qjs_free_value")
        .map_err(|_| "qjs_free_value export missing".to_string())?;
    free.call(&mut *store, ptr)
        .map_err(|_| "qjs_free_value trapped".to_string())
}

fn main() {
    if let Err(message) = run() {
        write_message(json!({"type": "init_error", "message": message}));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_GUEST_PAYLOAD_BYTES, classify_trap_error, js_string_literal,
        serialize_protocol_message, sha256_hex,
    };
    use serde_json::{Value, json};

    #[test]
    fn sha256_hex_matches_a_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn trap_classification_prefers_fuel_then_epoch_then_memory() {
        assert_eq!(
            classify_trap_error("wasm trap: all fuel consumed by WebAssembly"),
            "fuel"
        );
        assert_eq!(classify_trap_error("wasm trap: interrupt"), "deadline");
        assert_eq!(classify_trap_error("out of memory"), "memory");
        assert_eq!(classify_trap_error("unexpected guest failure"), "backend");
    }

    #[test]
    fn protocol_payload_bound_is_sixty_four_kibibytes() {
        assert_eq!(MAX_GUEST_PAYLOAD_BYTES, 65_536);
    }

    #[test]
    fn js_string_literal_escapes_quotes_and_line_separators() {
        assert_eq!(js_string_literal("a\"b"), "\"a\\\"b\"");
        assert_eq!(js_string_literal("a\u{2028}b"), "\"a\\u2028b\"");
    }

    #[test]
    fn protocol_message_escapes_javascript_line_separators() {
        let serialized = serialize_protocol_message(&json!({
            "type": "invocation",
            "result": "a\u{2028}b\u{2029}c",
        }))
        .unwrap_or_default();
        assert_eq!(
            serialized,
            "{\"result\":\"a\\u2028b\\u2029c\",\"type\":\"invocation\"}"
        );
        assert!(!serialized.contains('\u{2028}'));
        assert!(!serialized.contains('\u{2029}'));
        assert_eq!(
            serde_json::from_str::<Value>(&serialized)
                .ok()
                .and_then(|value| {
                    value
                        .get("result")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                }),
            Some("a\u{2028}b\u{2029}c".to_string())
        );
    }
}
