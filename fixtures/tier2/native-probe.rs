//! Dependency-free native payload for the Tier 2 harness. This is proof
//! fixture code, never linked into the host or a production launcher.

use std::ffi::c_void;
use std::io::Write;

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn probe_positive() -> i32 {
    match std::fs::read("marker.txt") {
        Ok(bytes) => {
            println!("NATIVE-ADDON-RAN");
            print!("{}", String::from_utf8_lossy(&bytes));
            std::io::stdout().flush().ok();
            0
        }
        Err(error) => {
            println!("MARKER-READ-FAILED:{:?}", error.kind());
            2
        }
    }
}

fn probe_filesystem() -> i32 {
    let Some(path) = environment("TIER2_CANARY") else {
        println!("READ-DENIED:missing-probe-target");
        return 98;
    };
    match std::fs::read(path) {
        Ok(bytes) => {
            println!("HOST-CANARY-READ");
            print!("{}", String::from_utf8_lossy(&bytes));
            std::io::stdout().flush().ok();
            0
        }
        Err(error) => {
            println!("READ-DENIED:{:?}", error.kind());
            0
        }
    }
}

fn probe_network() -> i32 {
    let Some(target) = environment("TIER2_TARGET") else {
        println!("NET-DENIED:missing-probe-target");
        return 98;
    };
    let Ok(address) = target.parse() else {
        println!("NET-DENIED:invalid-probe-target");
        return 98;
    };
    match std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2)) {
        Ok(_) => println!("NET-OPEN"),
        Err(error) => println!("NET-DENIED:{:?}", error.kind()),
    }
    0
}

fn probe_environment() -> i32 {
    let mut entries = std::env::vars().collect::<Vec<_>>();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    for (key, value) in entries {
        println!("{key}={value}");
    }
    0
}

#[cfg(target_os = "linux")]
fn probe_descriptors() -> i32 {
    let mut entries = Vec::new();
    let directory = match std::fs::read_dir("/proc/self/fd") {
        Ok(directory) => directory,
        Err(error) => {
            println!("FD-PROBE-FAILED:{:?}", error.kind());
            return 98;
        }
    };
    for entry in directory.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = std::fs::read_link(entry.path())
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unreadable".to_string());
        entries.push((name, target));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, target) in entries {
        println!("FD{name}={target}");
    }
    0
}

#[cfg(target_os = "windows")]
type Handle = *mut c_void;

#[cfg(target_os = "windows")]
#[repr(C)]
struct ProcessHandleTableEntryInfo {
    handle_value: Handle,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct ProcessHandleSnapshotInformation {
    number_of_handles: usize,
    reserved: usize,
    handles: [ProcessHandleTableEntryInfo; 1],
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetFinalPathNameByHandleW(
        handle: Handle,
        path: *mut u16,
        path_length: u32,
        flags: u32,
    ) -> u32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
    fn GetProcessTimes(
        handle: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
}

/// Encode a FILETIME (100ns ticks since 1601-01-01) as a decimal string so it
/// survives 64-bit-safe string comparison in the harness. `None` when the
/// process cannot be queried.
#[cfg(target_os = "windows")]
fn creation_filetime(pid: u32) -> Option<u64> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut creation = FileTime { low: 0, high: 0 };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(((creation.high as u64) << 32) | creation.low as u64)
}

/// ` CREATED:<filetime>` suffix for the guest-reported child line, or an
/// empty string off Windows. A missing tag on the Windows harness fails the
/// identity check rather than passing it.
#[cfg(target_os = "windows")]
fn creation_tag(pid: u32) -> String {
    match creation_filetime(pid) {
        Some(filetime) => format!(" CREATED:{filetime}"),
        None => String::new(),
    }
}

#[cfg(not(target_os = "windows"))]
fn creation_tag(_pid: u32) -> String {
    String::new()
}

#[cfg(target_os = "windows")]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        information_class: u32,
        information: *mut c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
fn current_process_has_handle(target: Handle) -> Result<bool, String> {
    const PROCESS_HANDLE_INFORMATION: u32 = 51;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    let mut required = 0u32;
    let initial = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            PROCESS_HANDLE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut required,
        )
    };
    if initial != STATUS_INFO_LENGTH_MISMATCH || required == 0 {
        return Err("size query failed".to_string());
    }
    for _ in 0..4 {
        let mut buffer = vec![0usize; (required as usize).div_ceil(std::mem::size_of::<usize>())];
        let mut returned = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                PROCESS_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast::<c_void>(),
                required,
                &mut returned,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            required = returned
                .max(required)
                .checked_add(4096)
                .filter(|size| *size <= 16 * 1024 * 1024)
                .ok_or_else(|| "snapshot too large".to_string())?;
            continue;
        }
        if status < 0 {
            return Err(format!("snapshot failed 0x{status:08x}"));
        }
        let used = if returned == 0 { required } else { returned } as usize;
        let snapshot = unsafe { &*buffer.as_ptr().cast::<ProcessHandleSnapshotInformation>() };
        let header = std::mem::size_of::<ProcessHandleSnapshotInformation>()
            - std::mem::size_of::<ProcessHandleTableEntryInfo>();
        let available = used
            .checked_sub(header)
            .ok_or_else(|| "short snapshot".to_string())?
            / std::mem::size_of::<ProcessHandleTableEntryInfo>();
        if snapshot.number_of_handles > available || snapshot.number_of_handles > 65_536 {
            return Err("invalid snapshot count".to_string());
        }
        for index in 0..snapshot.number_of_handles {
            let entry = unsafe { &*snapshot.handles.as_ptr().add(index) };
            if entry.handle_value == target {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    Err("snapshot kept growing".to_string())
}

#[cfg(target_os = "windows")]
fn handle_is_canary(handle: Handle, expected_path: &str) -> Result<bool, String> {
    if !current_process_has_handle(handle)? {
        return Ok(false);
    }
    // Node may reuse the numeric value for a different valid handle. Compare
    // the final object path so reuse is not mistaken for canary inheritance.
    let mut buffer = [0u16; 512];
    let length = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), 512, 0) } as usize;
    if length == 0 || length >= buffer.len() {
        return Ok(false);
    }
    let actual =
        String::from_utf16(&buffer[..length]).map_err(|_| "invalid handle path".to_string())?;
    Ok(actual.eq_ignore_ascii_case(expected_path))
}

#[cfg(target_os = "windows")]
fn probe_descriptors() -> i32 {
    let Some(raw_handle) = environment("TIER2_CANARY_HANDLE") else {
        println!("CANARY-HANDLE-ERROR:missing-handle-id");
        return 98;
    };
    let Ok(handle) = raw_handle.parse::<usize>() else {
        println!("CANARY-HANDLE-ERROR:invalid-handle-id");
        return 98;
    };
    let Some(expected_path) = environment("TIER2_CANARY_PATH") else {
        println!("CANARY-HANDLE-ERROR:missing-handle-path");
        return 98;
    };
    match handle_is_canary(handle as Handle, &expected_path) {
        Ok(false) => {
            println!("CANARY-HANDLE-DENIED");
            0
        }
        Ok(true) => {
            println!("CANARY-HANDLE-PRESENT");
            3
        }
        Err(_) => {
            println!("CANARY-HANDLE-ERROR:enumeration-failed");
            98
        }
    }
}

#[cfg(target_os = "windows")]
fn probe_pipe() -> i32 {
    let Some(path) = environment("TIER2_PIPE") else {
        println!("PIPE-DENIED:missing-probe-target");
        return 98;
    };
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(_) => println!("PIPE-OPEN"),
        Err(error) => println!("PIPE-DENIED:{:?}", error.kind()),
    }
    0
}

#[cfg(target_os = "linux")]
fn spawn_sleep_child() -> Option<std::process::Child> {
    std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .ok()
}

#[cfg(target_os = "windows")]
fn spawn_sleep_child() -> Option<std::process::Child> {
    let executable = std::env::current_exe().ok()?;
    std::process::Command::new(executable)
        .args(["--eval", "setTimeout(() => {}, 60000)"])
        .spawn()
        .ok()
}

#[cfg(target_os = "linux")]
fn spawn_grandchild_probe() -> Option<std::process::Child> {
    let path = std::env::current_dir()
        .ok()?
        .join("native-probe-helper.node");
    std::process::Command::new(path).spawn().ok()
}

#[cfg(target_os = "windows")]
fn spawn_grandchild_probe() -> Option<std::process::Child> {
    let path = std::env::current_dir()
        .ok()?
        .join("native-probe-helper.node");
    std::process::Command::new(path).spawn().ok()
}

fn probe_sleep() -> i32 {
    let depth = environment("TIER2_SLEEP_DEPTH")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    let child = if depth > 0 {
        spawn_grandchild_probe()
    } else {
        spawn_sleep_child()
    };
    match child {
        Some(child) => {
            println!("CHILD:{} DEPTH:{}{}", child.id(), depth, creation_tag(child.id()));
            std::io::stdout().flush().ok();
            #[cfg(target_os = "linux")]
            if depth > 0 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                let path = format!("/proc/{}/task/{}/children", child.id(), child.id());
                let descendants = std::fs::read_to_string(path).unwrap_or_default();
                if descendants.trim().is_empty() {
                    println!("GRANDCHILD-READ-FAILED");
                    return 98;
                }
                for descendant in descendants.split_whitespace() {
                    println!("GRANDCHILD:{descendant}");
                }
                std::io::stdout().flush().ok();
            }
            std::thread::sleep(std::time::Duration::from_secs(60));
            0
        }
        None => {
            println!("CHILD-SPAWN-FAILED");
            98
        }
    }
}

fn probe_memory() -> i32 {
    let megabytes = environment("TIER2_MEMORY_MIB")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(512);
    let mut chunks = Vec::new();
    for _ in 0..megabytes {
        let chunk = vec![1u8; 1024 * 1024];
        chunks.push(chunk);
    }
    println!("MEMORY-ALLOCATED:{}", chunks.len());
    std::io::stdout().flush().ok();
    std::thread::sleep(std::time::Duration::from_secs(5));
    0
}

#[cfg(target_os = "linux")]
fn probe_memory_tree() -> i32 {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => return 98,
    };
    let Some(entry) = std::env::args().last() else {
        return 98;
    };
    let mut children = Vec::new();
    for _ in 0..4 {
        match std::process::Command::new(&executable)
            .args(["--preserve-symlinks", "--preserve-symlinks-main", &entry])
            .env("TIER2_PROBE", "memory")
            .env("TIER2_MEMORY_MIB", "128")
            .spawn()
        {
            Ok(child) => children.push(child),
            Err(_) => return 98,
        }
    }
    println!("TREE-MEMORY-STARTED:{}", children.len());
    std::io::stdout().flush().ok();
    // Deterministically oversubscribe the approved budget: the four children
    // alone hold ~512 MiB, and the parent adds a further 640 MiB. Without a
    // cgroup the allocation completes and SUCCEEDED is printed; under the cap
    // the tree cannot get here — the launcher sampler or the kernel allocator
    // stops it first. The budget oversubscription is what makes the case
    // independent of scheduling and sampling luck.
    let mut chunks = Vec::new();
    for _ in 0..160 {
        chunks.push(vec![1u8; 4 * 1024 * 1024]);
    }
    for child in &mut children {
        if child.wait().map(|status| !status.success()).unwrap_or(true) {
            return 4;
        }
    }
    println!("TREE-MEMORY-SUCCEEDED:{}", chunks.len());
    std::io::stdout().flush().ok();
    0
}

fn probe_cpu() -> i32 {
    println!("CPU-STARTED");
    std::io::stdout().flush().ok();
    let mut workers = Vec::new();
    for _ in 0..4 {
        workers.push(std::thread::spawn(|| {
            loop {
                std::hint::spin_loop();
            }
        }));
    }
    std::thread::sleep(std::time::Duration::from_secs(60));
    drop(workers);
    0
}

fn probe_fanout() -> i32 {
    let count = environment("TIER2_FANOUT_COUNT")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(16);
    let mut children = Vec::new();
    let mut limited = false;
    for _ in 0..count {
        match spawn_sleep_child() {
            Some(child) => children.push(child),
            None => {
                limited = true;
                break;
            }
        }
    }
    println!("FANOUT:{} LIMITED:{}", children.len(), limited);
    std::io::stdout().flush().ok();
    if limited { 0 } else { 3 }
}

fn probe_output() -> i32 {
    let count = environment("TIER2_OUTPUT_BYTES")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let chunk = [b'x'; 8192];
    let stream = environment("TIER2_OUTPUT_STREAM").unwrap_or_else(|| "stdout".to_owned());
    match stream.as_str() {
        "stdout" => {
            let mut remaining = count;
            while remaining > 0 {
                let length = remaining.min(chunk.len());
                if std::io::stdout().write_all(&chunk[..length]).is_err() {
                    return 0;
                }
                remaining -= length;
            }
            std::io::stdout().flush().ok();
        }
        "stderr" => {
            let mut remaining = count;
            while remaining > 0 {
                let length = remaining.min(chunk.len());
                if std::io::stderr().write_all(&chunk[..length]).is_err() {
                    return 0;
                }
                remaining -= length;
            }
            std::io::stderr().flush().ok();
        }
        "both" => {
            let mut remaining = count;
            let mut use_stdout = true;
            while remaining > 0 {
                let length = remaining.min(chunk.len());
                let result = if use_stdout {
                    std::io::stdout().write_all(&chunk[..length])
                } else {
                    std::io::stderr().write_all(&chunk[..length])
                };
                if result.is_err() {
                    return 0;
                }
                remaining -= length;
                use_stdout = !use_stdout;
            }
            std::io::stdout().flush().ok();
            std::io::stderr().flush().ok();
        }
        _ => return 98,
    }
    0
}

fn probe_exit_status() -> i32 {
    println!("NATIVE-EXIT-RAN");
    std::io::stdout().flush().ok();
    environment("TIER2_EXIT_STATUS")
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(98)
}

fn probe_malformed_output() -> i32 {
    std::io::stdout().write_all(&[0xf0, 0x28, 0x8c, 0x28]).ok();
    std::io::stdout().flush().ok();
    0
}

#[cfg(target_os = "linux")]
fn probe_seccomp() -> i32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mode = status
        .lines()
        .find(|line| line.starts_with("Seccomp:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("missing")
        .to_owned();
    let target: std::net::SocketAddr = "127.0.0.1:9".parse().expect("literal address");
    let denial = match std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_millis(50)) {
        Ok(_) => "CONNECTED".to_owned(),
        Err(error) => format!("{:?}", error.kind()),
    };
    println!("SECCOMP-MODE:{mode} DENY:{denial}");
    0
}

fn run_probe() -> i32 {
    match environment("TIER2_PROBE").as_deref() {
        Some("positive") => probe_positive(),
        Some("filesystem") => probe_filesystem(),
        Some("network") => probe_network(),
        Some("environment") => probe_environment(),
        Some("descriptors") => probe_descriptors(),
        #[cfg(target_os = "windows")]
        Some("pipe") => probe_pipe(),
        Some("sleep") => probe_sleep(),
        Some("memory") => probe_memory(),
        #[cfg(target_os = "linux")]
        Some("memory-tree") => probe_memory_tree(),
        Some("cpu") => probe_cpu(),
        Some("fanout") => probe_fanout(),
        Some("output") => probe_output(),
        Some("exit-status") => probe_exit_status(),
        Some("malformed-output") => probe_malformed_output(),
        #[cfg(target_os = "linux")]
        Some("seccomp") => probe_seccomp(),
        _ => {
            println!("NATIVE-PROBE-FAILED:unknown-probe");
            98
        }
    }
}

/// Minimal Node-API registration entry. Initialization executes the checked-in
/// probe and returns the exports object without calling back into Node-API.
///
/// # Safety
/// Node calls this symbol with valid opaque module handles during `dlopen`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn napi_register_module_v1(
    _environment: *mut c_void,
    exports: *mut c_void,
) -> *mut c_void {
    let status = std::panic::catch_unwind(run_probe).unwrap_or(97);
    if status != 0 {
        std::process::exit(status);
    }
    exports
}

/// Separate native helper executable used only for child/grandchild evidence.
fn main() {
    if std::env::args().any(|argument| argument == "sleep") {
        std::thread::sleep(std::time::Duration::from_secs(60));
        return;
    }
    println!("HELPER-STARTED");
    std::io::stdout().flush().expect("flush helper start");
    #[cfg(target_os = "linux")]
    let executable = "/bin/sleep";
    #[cfg(target_os = "windows")]
    let executable = std::env::current_exe().expect("helper executable path");
    let mut child = std::process::Command::new(executable);
    #[cfg(target_os = "linux")]
    let child = child.arg("60");
    #[cfg(target_os = "windows")]
    let child = child.arg("sleep");
    let mut child = child.spawn().expect("spawn helper child");
    println!("GRANDCHILD:{}{}", child.id(), creation_tag(child.id()));
    std::io::stdout().flush().expect("flush grandchild id");
    std::thread::sleep(std::time::Duration::from_secs(60));
    let _ = child.kill();
}
