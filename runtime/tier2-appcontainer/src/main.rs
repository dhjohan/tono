//! Tier 2 Windows AppContainer launcher and payload probe.
//!
//! `docs/tier2-os-sandbox-spec.md` §4.2 and ADR 0005 §3: a native-bound guest
//! runs as a direct child in a per-identity AppContainer profile with no broad
//! capabilities, a scrubbed environment block, only bounded standard handles
//! inherited, and a Job Object carrying active-process/memory limits and
//! kill-on-close semantics. Termination is awaited and exit observed.
//!
//! This binary has two roles:
//! - `run ... -- <exe> <args>`: the launcher. It canonicalizes nothing about
//!   consent (that is the Node policy pack's gate); it confines an already
//!   admitted argv and forwards bounded output.
//! - `payload-*`: deterministic in-sandbox probe payloads used by the Phase G
//!   evidence harness. The payload is this same binary re-executed inside the
//!   container, so scenario behavior does not depend on shell availability.
//!
//! The crate is deliberately dependency-free: Win32 surface is bound directly
//! over advapi32/kernel32 so no fetched crate enters the supply chain.

use std::env;
use std::ffi::{c_void, OsStr};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Win32 bindings (advapi32 / kernel32, bound directly; see module docs)
// ---------------------------------------------------------------------------

type Bool = i32;
type Handle = *mut c_void;
type HResult = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

const ERROR_SUCCESS: u32 = 0;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;

const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

const WAIT_OBJECT_0: u32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;

const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
const PROCESS_VM_READ: u32 = 0x0010;
const OPEN_EXISTING: u32 = 3;
const STD_INPUT_HANDLE_ID: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE_ID: u32 = -11i32 as u32;
const STD_ERROR_HANDLE_ID: u32 = -12i32 as u32;

const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const SE_FILE_OBJECT: u32 = 1;
const SET_ACCESS: u32 = 2;
const NO_MULTIPLE_TRUSTEE: u32 = 0;
const TRUSTEE_IS_SID: u32 = 0;
const TRUSTEE_IS_USER: u32 = 0;
const CONTAINER_INHERIT_ACE: u32 = 0x0000_0002;
const OBJECT_INHERIT_ACE: u32 = 0x0000_0001;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: Bool,
}

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut c_void,
    capabilities: *const c_void,
    capability_count: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Default)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *const u16,
    lp_desktop: *const u16,
    lp_title: *const u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *const u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct JobBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct JobExtendedLimitInformation {
    basic_limit_information: JobBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct TrusteeW {
    multiple_trustee: *mut TrusteeW,
    multiple_trustee_operation: u32,
    trustee_form: u32,
    trustee_type: u32,
    ptstr_name: *mut u16,
}

#[repr(C)]
struct ExplicitAccessW {
    grf_access_permissions: u32,
    grf_access_mode: u32,
    grf_inheritance: u32,
    trustee: TrusteeW,
}

#[link(name = "advapi32")]
extern "system" {
    fn CreateAppContainerProfile(
        app_container_name: *const u16,
        display_name: *const u16,
        description: *const u16,
        capabilities: *const c_void,
        capability_count: u32,
        out_sid: *mut *mut c_void,
    ) -> HResult;
    fn DeriveAppContainerSidFromAppContainerName(
        app_container_name: *const u16,
        out_sid: *mut *mut c_void,
    ) -> HResult;
    fn OpenProcessToken(process: Handle, desired_access: u32, out_token: *mut Handle) -> Bool;
    fn SetEntriesInAclW(
        count: u32,
        entries: *const ExplicitAccessW,
        old_acl: *const c_void,
        new_acl: *mut *mut c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        object_name: *mut u16,
        object_type: u32,
        info: u32,
        owner: *const c_void,
        group: *const c_void,
        dacl: *const c_void,
        sacl: *const c_void,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetEnvironmentStringsW() -> *const u16;
    fn FreeEnvironmentStringsW(block: *const u16) -> Bool;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn CreatePipe(read: *mut Handle, write: *mut Handle, attrs: *const SecurityAttributes) -> Bool;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> Bool;
    fn PeekNamedPipe(
        handle: Handle,
        buf: *mut u8,
        buf_size: u32,
        read_out: *mut u32,
        avail_out: *mut u32,
        left_out: *mut u32,
    ) -> Bool;
    fn ReadFile(
        handle: Handle,
        buf: *mut u8,
        to_read: u32,
        read_out: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(handle: Handle, exit_code: *mut u32) -> Bool;
    fn TerminateProcess(handle: Handle, exit_code: u32) -> Bool;
    fn ResumeThread(thread: Handle) -> u32;
    fn CreateJobObjectW(attrs: *const SecurityAttributes, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        info_class: i32,
        info: *const c_void,
        info_len: u32,
    ) -> Bool;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size_out: *mut usize,
    ) -> Bool;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        previous: *mut c_void,
        error_out: *const c_void,
    ) -> Bool;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessAsUserW(
        token: Handle,
        application: *const u16,
        command_line: *mut u16,
        process_attrs: *const c_void,
        thread_attrs: *const c_void,
        inherit_handles: Bool,
        creation_flags: u32,
        environment: *const c_void,
        current_dir: *const u16,
        startup_info: *const StartupInfoExW,
        process_info: *mut ProcessInformation,
    ) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        attrs: *const c_void,
        creation: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn GetStdHandle(which: u32) -> Handle;
    fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> Handle;
    fn GetProcessHandleCount(process: Handle, count: *mut u32) -> Bool;
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = OsStr::new(s).encode_wide().collect();
    v.push(0);
    v
}

fn os_wide(p: &Path) -> Vec<u16> {
    let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
    v.push(0);
    v
}

/// Quote one command-line argument per the Windows CreateProcess rules.
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2));
                backslashes = 0;
                out.push_str("\\\"");
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn join_command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

// Environment scrubbing strategy (measured on Windows 10/11):
// `CreateProcessAsUserW` with an explicit `lpEnvironment` block fails with
// ERROR_ENVVAR_NOT_FOUND (203) under the security-capabilities attribute —
// for every block tried, including the OS's own block passed verbatim —
// while a NULL block succeeds and lets the OS apply AppContainer profile
// redirections (LOCALAPPDATA/TEMP/TMP) itself. The launcher therefore
// scrubs its OWN process environment to the allowlist with
// `SetEnvironmentVariableW`, applies caller extras, and spawns with a NULL
// block so the child inherits exactly the scrubbed set. Anything not
// allowlisted — credentials, tokens, tooling state — is deleted from the
// launcher's block before any child exists.

/// Is `name` allowed to cross into the confined child?
fn env_key_allowed(name: &str) -> bool {
    // Hidden per-drive entries ("=C:") and nameless entries never cross.
    if name.is_empty() || name.starts_with('=') {
        return false;
    }
    SYSTEM_ENV_KEYS
        .iter()
        .any(|key| key.eq_ignore_ascii_case(name))
}

/// Names present in this process's OS environment block, in block order.
fn os_env_names() -> Vec<String> {
    let mut names = Vec::new();
    let raw = unsafe { GetEnvironmentStringsW() };
    if raw.is_null() {
        return names;
    }
    let mut offset: usize = 0;
    loop {
        let start = offset;
        while unsafe { *raw.add(offset) } != 0 {
            offset += 1;
        }
        if offset == start {
            break;
        }
        let slice = unsafe { std::slice::from_raw_parts(raw.add(start), offset - start) };
        let text = String::from_utf16_lossy(slice);
        if let Some((key, _)) = text.split_once('=') {
            names.push(key.to_owned());
        }
        offset += 1;
    }
    unsafe {
        FreeEnvironmentStringsW(raw);
    }
    names
}

/// Delete every non-allowlisted variable from this process's environment,
/// pin `PATH` to the system directories, then apply caller extras (already
/// allowlisted by the harness) so the NULL-block child inherits exactly the
/// scrubbed set. Returns Err if a deletion/set fails.
fn scrub_own_environment(extra: &[(String, String)]) -> Result<(), String> {
    for name in os_env_names() {
        if !env_key_allowed(&name) {
            let wide_name = wide(&name);
            let ok = unsafe { SetEnvironmentVariableW(wide_name.as_ptr(), std::ptr::null()) };
            if ok == 0 {
                return Err(last_error("SetEnvironmentVariableW(delete) failed"));
            }
        }
    }
    let path_wide = wide("PATH");
    let path_value = wide(r"C:\Windows\System32;C:\Windows");
    let ok = unsafe { SetEnvironmentVariableW(path_wide.as_ptr(), path_value.as_ptr()) };
    if ok == 0 {
        return Err(last_error("SetEnvironmentVariableW(PATH) failed"));
    }
    for (key, value) in extra {
        let wide_name = wide(key);
        let wide_value = wide(value);
        let ok = unsafe { SetEnvironmentVariableW(wide_name.as_ptr(), wide_value.as_ptr()) };
        if ok == 0 {
            return Err(last_error("SetEnvironmentVariableW(extra) failed"));
        }
    }
    Ok(())
}

/// System session variables copied from the launcher's own environment into
/// every confined child's block. Creating an AppContainer process with an
/// explicit block fails (ERROR_ENVVAR_NOT_FOUND) when variables the OS
/// searches for are absent, so the block carries the standard non-secret
/// session set. Anything not listed here — credentials, tokens, tooling
/// state — never crosses into the container.
const SYSTEM_ENV_KEYS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ComSpec",
    "COMPUTERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PATH",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

fn last_error(message: &str) -> String {
    let code = unsafe { GetLastError() };
    format!("{message} (win32 error {code})")
}

/// RAII handle wrapper: closes on drop so early returns cannot leak handles.
struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

impl OwnedHandle {
    fn raw(&self) -> Handle {
        self.0
    }
    fn into_raw(mut self) -> Handle {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

// ---------------------------------------------------------------------------
// AppContainer profile and ACL grants
// ---------------------------------------------------------------------------

/// Derive (creating if needed) the AppContainer SID for `profile_name`.
fn container_sid(profile_name: &str) -> Result<*mut c_void, String> {
    let name = wide(profile_name);
    let mut sid: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            name.as_ptr(),
            name.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr >= 0 && !sid.is_null() {
        return Ok(sid);
    }
    // Already exists (or create raced): derive the existing SID instead.
    let mut existing: *mut c_void = std::ptr::null_mut();
    let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut existing) };
    if hr2 < 0 || existing.is_null() {
        return Err(format!(
            "CreateAppContainerProfile/DeriveAppContainerSid failed (0x{hr:08x} / 0x{hr2:08x})"
        ));
    }
    if !sid.is_null() {
        unsafe {
            LocalFree(sid);
        }
    }
    Ok(existing)
}

/// Grant `sid` `access` (inheriting) on the filesystem object at `path`.
fn grant_access(path: &Path, sid: *mut c_void, access: u32) -> Result<(), String> {
    // For a SID trustee, ptstr_name points at the SID bytes themselves;
    // SetEntriesInAclW copies them into the new ACL during the call.
    let entry = ExplicitAccessW {
        grf_access_permissions: access,
        grf_access_mode: SET_ACCESS,
        grf_inheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        trustee: TrusteeW {
            multiple_trustee: std::ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_USER,
            ptstr_name: sid.cast::<u16>(),
        },
    };

    let mut new_acl: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { SetEntriesInAclW(1, &entry, std::ptr::null(), &mut new_acl) };
    if rc != ERROR_SUCCESS || new_acl.is_null() {
        return Err(format!(
            "SetEntriesInAclW failed for {} (win32 error {rc})",
            path.display()
        ));
    }
    let mut path_wide = os_wide(path);
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null(),
            std::ptr::null(),
            new_acl,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(new_acl);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW failed for {} (win32 error {rc})",
            path.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Launcher
// ---------------------------------------------------------------------------

struct RunConfig {
    profile_name: String,
    guest_dir: String,
    writable_dir: Option<String>,
    timeout_ms: u64,
    memory_bytes: u64,
    max_output_bytes: usize,
    env: Vec<(String, String)>,
    argv: Vec<String>,
}

fn fail(message: String) -> ExitCode {
    eprintln!("tier2-appcontainer: {message}");
    ExitCode::from(2)
}

/// Drain one pipe in a helper thread until EOF (used after process exit).
fn spawn_reader(handle: Handle) -> thread::JoinHandle<Vec<u8>> {
    let raw = handle as usize;
    thread::spawn(move || {
        let mut file =
            unsafe { std::fs::File::from_raw_handle(raw as std::os::windows::io::RawHandle) };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        buf
    })
}

fn available_bytes(handle: Handle) -> u32 {
    let mut avail: u32 = 0;
    let ok = unsafe {
        PeekNamedPipe(
            handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut avail,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        0
    } else {
        avail
    }
}

fn read_available(handle: Handle, cap_remaining: usize, store: &mut Vec<u8>) -> bool {
    // Returns false when the output cap was exceeded by incoming data.
    let avail = available_bytes(handle);
    if avail == 0 {
        return true;
    }
    let to_read = std::cmp::min(avail as usize, 8192);
    let mut buf = vec![0u8; to_read];
    let mut read_back: u32 = 0;
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            to_read as u32,
            &mut read_back,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || read_back == 0 {
        return true;
    }
    buf.truncate(read_back as usize);
    if buf.len() > cap_remaining {
        let keep = cap_remaining.min(buf.len());
        store.extend_from_slice(&buf[..keep]);
        return false;
    }
    store.extend_from_slice(&buf);
    true
}

fn run_launcher(cfg: RunConfig) -> ExitCode {
    let guest_dir = Path::new(&cfg.guest_dir);
    if !guest_dir.is_dir() {
        return fail(format!("guest dir does not exist: {}", cfg.guest_dir));
    }
    if cfg.argv.is_empty() {
        return fail("empty guest argv".to_owned());
    }
    let exe_path_buf = PathBuf::from(&cfg.argv[0]);
    let exe_path = exe_path_buf.as_path();

    let sid = match container_sid(&cfg.profile_name) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let grant_result = (|| -> Result<(), String> {
        grant_access(guest_dir, sid, GENERIC_READ | GENERIC_EXECUTE)?;
        if exe_path.exists() {
            grant_access(exe_path, sid, GENERIC_READ | GENERIC_EXECUTE)?;
        }
        if let Some(w) = &cfg.writable_dir {
            grant_access(
                Path::new(w),
                sid,
                GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = grant_result {
        unsafe {
            LocalFree(sid);
        }
        return fail(e);
    }

    // Scrub this process's environment before spawning: the child is created
    // with a NULL environment block and inherits exactly this scrubbed set.
    if let Err(e) = scrub_own_environment(&cfg.env) {
        unsafe {
            LocalFree(sid);
        }
        return fail(e);
    }

    let code = run_confined(cfg, sid, exe_path);
    unsafe {
        LocalFree(sid);
    }
    code
}

fn run_confined(cfg: RunConfig, sid: *mut c_void, _exe_path: &Path) -> ExitCode {
    // Pipes: child ends inheritable, parent ends non-inheritable.
    let inheritable = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let make_pipe = || -> Option<(Handle, Handle)> {
        let mut read_end: Handle = std::ptr::null_mut();
        let mut write_end: Handle = std::ptr::null_mut();
        let ok = unsafe { CreatePipe(&mut read_end, &mut write_end, &inheritable) };
        if ok == 0 {
            None
        } else {
            Some((read_end, write_end))
        }
    };
    let (stdin_read, stdin_write) = match make_pipe() {
        Some(p) => p,
        None => return fail(last_error("CreatePipe(stdin) failed")),
    };
    let (stdout_read, stdout_write) = match make_pipe() {
        Some(p) => p,
        None => return fail(last_error("CreatePipe(stdout) failed")),
    };
    let (stderr_read, stderr_write) = match make_pipe() {
        Some(p) => p,
        None => return fail(last_error("CreatePipe(stderr) failed")),
    };
    for parent_end in [stdin_write, stdout_read, stderr_read] {
        unsafe {
            SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0);
        }
    }
    let stdin_write_owned = OwnedHandle(stdin_write);
    let stdout_read_owned = OwnedHandle(stdout_read);
    let stderr_read_owned = OwnedHandle(stderr_read);

    // Token + security capabilities attribute.
    let mut token: Handle = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) };
    if ok == 0 {
        return fail(last_error("OpenProcessToken failed"));
    }
    let token_owned = OwnedHandle(token);

    let mut sec_cap = SecurityCapabilities {
        app_container_sid: sid,
        capabilities: std::ptr::null(),
        capability_count: 0,
        reserved: 0,
    };

    // Security-capabilities attribute carrying the container SID, with the
    // child created from a NULL environment block (the launcher's own block
    // was scrubbed first; see `scrub_own_environment`).
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return fail("InitializeProcThreadAttributeList size query failed".to_owned());
    }
    let attr_words = (attr_size + std::mem::size_of::<usize>() - 1) / std::mem::size_of::<usize>();
    let mut attr_buffer: Vec<usize> = vec![0; attr_words];
    let attr_list = attr_buffer.as_mut_ptr().cast::<c_void>();
    let ok = unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) };
    if ok == 0 {
        return fail(last_error("InitializeProcThreadAttributeList failed"));
    }
    let ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &mut sec_cap as *mut SecurityCapabilities as *mut c_void,
            std::mem::size_of::<SecurityCapabilities>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if ok == 0 {
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
        return fail(last_error("UpdateProcThreadAttribute failed"));
    }

    let mut startup = StartupInfoExW {
        startup_info: StartupInfoW {
            cb: std::mem::size_of::<StartupInfoExW>() as u32,
            dw_flags: STARTF_USESTDHANDLES,
            h_std_input: stdin_read,
            h_std_output: stdout_write,
            h_std_error: stderr_write,
            ..Default::default()
        },
        lp_attribute_list: attr_list,
    };

    let command_line_text = join_command_line(&cfg.argv);
    let mut command_line: Vec<u16> = command_line_text.encode_utf16().collect();
    command_line.push(0);
    let cwd_wide = os_wide(Path::new(&cfg.guest_dir));

    let mut proc_info = ProcessInformation::default();
    let creation_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW;
    let ok = unsafe {
        CreateProcessAsUserW(
            token_owned.raw(),
            std::ptr::null(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            creation_flags,
            std::ptr::null(),
            cwd_wide.as_ptr(),
            &startup,
            &mut proc_info,
        )
    };
    if !attr_list.is_null() {
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
    }
    // Referenced only while CreateProcessAsUserW runs; attributes consumed.
    let _ = &mut sec_cap;
    let _ = &mut startup;
    if ok == 0 {
        drop(stdin_write_owned);
        drop(stdout_read_owned);
        drop(stderr_read_owned);
        return fail(last_error("CreateProcessAsUserW (AppContainer) failed"));
    }
    let process_handle = OwnedHandle(proc_info.h_process);
    let thread_handle = OwnedHandle(proc_info.h_thread);

    // Child ends are no longer needed in the parent.
    unsafe {
        CloseHandle(stdin_read);
        CloseHandle(stdout_write);
        CloseHandle(stderr_write);
    }
    // EOF on the child's stdin immediately.
    drop(stdin_write_owned);

    // Job object: limits + kill-on-close, assigned before resume.
    let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job_raw.is_null() || job_raw == INVALID_HANDLE_VALUE {
        return fail(last_error("CreateJobObjectW failed"));
    }
    let job = OwnedHandle(job_raw);
    let mut limits = JobExtendedLimitInformation::default();
    let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    if cfg.memory_bytes > 0 {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.process_memory_limit = cfg.memory_bytes as usize;
        limits.job_memory_limit = cfg.memory_bytes as usize;
    }
    limits.basic_limit_information.limit_flags = flags;
    // Bounded process tree: enough for a guest and its direct children, so
    // the kill-tree evidence (supervisor termination of the whole job) is
    // exercised rather than short-circuited by the limit.
    limits.basic_limit_information.active_process_limit = 8;
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &limits as *const JobExtendedLimitInformation as *const c_void,
            std::mem::size_of::<JobExtendedLimitInformation>() as u32,
        )
    };
    if ok == 0 {
        return fail(last_error("SetInformationJobObject failed"));
    }
    let ok = unsafe { AssignProcessToJobObject(job.raw(), process_handle.raw()) };
    if ok == 0 {
        return fail(last_error("AssignProcessToJobObject failed"));
    }

    unsafe {
        ResumeThread(thread_handle.raw());
    }

    // Poll loop: drain output, enforce deadline and output cap, await exit.
    let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms.max(1));
    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
    let mut exceeded = false;
    loop {
        let wait = unsafe { WaitForSingleObject(process_handle.raw(), 10) };
        let cap_ok_out = if stdout_buf.len() < cfg.max_output_bytes {
            read_available(
                stdout_read_owned.raw(),
                cfg.max_output_bytes - stdout_buf.len(),
                &mut stdout_buf,
            )
        } else {
            true
        };
        let cap_ok_err = if stderr_buf.len() < cfg.max_output_bytes {
            read_available(
                stderr_read_owned.raw(),
                cfg.max_output_bytes - stderr_buf.len(),
                &mut stderr_buf,
            )
        } else {
            true
        };
        if !cap_ok_out || !cap_ok_err {
            exceeded = true;
            break;
        }
        if wait == WAIT_OBJECT_0 {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let exited_naturally = unsafe { WaitForSingleObject(process_handle.raw(), 0) } == WAIT_OBJECT_0;
    let timed_out = !exceeded && !exited_naturally && Instant::now() >= deadline;

    if exceeded || (!exited_naturally && !timed_out) {
        // Output cap (or a wait failure): terminate the confined process.
        unsafe {
            TerminateProcess(process_handle.raw(), 125);
        }
    } else if timed_out {
        unsafe {
            TerminateProcess(process_handle.raw(), 124);
        }
    }
    // Closing the job kills any remaining assigned children (kill-tree).
    drop(job);
    unsafe {
        WaitForSingleObject(process_handle.raw(), INFINITE);
    }

    // Drain whatever remains until EOF (child tree gone, pipes closed).
    let stdout_rest = spawn_reader(stdout_read_owned.into_raw());
    let stderr_rest = spawn_reader(stderr_read_owned.into_raw());
    let mut stdout_all = stdout_buf;
    stdout_all.extend(stdout_rest.join().unwrap_or_default());
    let mut stderr_all = stderr_buf;
    stderr_all.extend(stderr_rest.join().unwrap_or_default());
    if stdout_all.len() > cfg.max_output_bytes {
        stdout_all.truncate(cfg.max_output_bytes);
    }
    if stderr_all.len() > cfg.max_output_bytes {
        stderr_all.truncate(cfg.max_output_bytes);
    }
    let _ = std::io::stdout().write_all(&stdout_all);
    let _ = std::io::stderr().write_all(&stderr_all);

    let mut exit_code: u32 = 0;
    unsafe {
        GetExitCodeProcess(process_handle.raw(), &mut exit_code);
    }

    if exceeded {
        eprintln!("__TIER2_OUTPUT_LIMIT__");
        return ExitCode::from(125);
    }
    if timed_out {
        eprintln!("__TIER2_TIMEOUT__");
        return ExitCode::from(124);
    }
    ExitCode::from(exit_code as u8)
}

// ---------------------------------------------------------------------------
// Payload probes (run inside the container; also runnable bare for debugging)
// ---------------------------------------------------------------------------

fn payload_read(args: &[String]) -> ExitCode {
    match args.first() {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(content) => {
                print!("{content}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("READ-DENIED {e}");
                ExitCode::from(1)
            }
        },
        None => ExitCode::from(2),
    }
}

fn payload_env(_args: &[String]) -> ExitCode {
    let mut entries: Vec<(String, String)> = env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    entries.sort();
    for (k, v) in entries {
        println!("{k}={v}");
    }
    ExitCode::SUCCESS
}

fn payload_net(_args: &[String]) -> ExitCode {
    let targets = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 1)), 81),
    ];
    let mut opened = false;
    for target in targets {
        if TcpStream::connect_timeout(&target, Duration::from_secs(2)).is_ok() {
            opened = true;
        }
    }
    println!("{}", if opened { "NET-OPEN" } else { "NET-DENIED" });
    ExitCode::SUCCESS
}

fn payload_pipe(args: &[String]) -> ExitCode {
    match args.first() {
        Some(name) => {
            let pipe_path = format!(r"\\.\pipe\{name}");
            let wide_path = wide(&pipe_path);
            let handle = unsafe {
                CreateFileW(
                    wide_path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                let code = unsafe { GetLastError() };
                println!("PIPE-DENIED {code}");
                ExitCode::from(1)
            } else {
                println!("PIPE-OPENED");
                unsafe {
                    CloseHandle(handle);
                }
                ExitCode::SUCCESS
            }
        }
        None => ExitCode::from(2),
    }
}

fn payload_handles(args: &[String]) -> ExitCode {
    let stdin_ok = {
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE_ID) };
        !h.is_null() && h != INVALID_HANDLE_VALUE
    };
    let stdout_ok = {
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE_ID) };
        !h.is_null() && h != INVALID_HANDLE_VALUE
    };
    let stderr_ok = {
        let h = unsafe { GetStdHandle(STD_ERROR_HANDLE_ID) };
        !h.is_null() && h != INVALID_HANDLE_VALUE
    };
    println!(
        "STDIN:{} STDOUT:{} STDERR:{}",
        if stdin_ok { "ok" } else { "missing" },
        if stdout_ok { "ok" } else { "missing" },
        if stderr_ok { "ok" } else { "missing" }
    );
    let mut count: u32 = 0;
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    println!(
        "HANDLE-COUNT:{}",
        if ok != 0 {
            count.to_string()
        } else {
            "unknown".to_owned()
        }
    );
    if let Some(pid_text) = args.first() {
        if let Ok(pid) = pid_text.parse::<u32>() {
            let handle = unsafe { OpenProcess(PROCESS_VM_READ, 0, pid) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                let code = unsafe { GetLastError() };
                println!("PROC-OPEN-DENIED {code}");
            } else {
                println!("PROC-OPENED");
                unsafe {
                    CloseHandle(handle);
                }
            }
        }
    }
    ExitCode::SUCCESS
}

fn payload_sleep(args: &[String]) -> ExitCode {
    let secs: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(60);
    thread::sleep(Duration::from_secs(secs));
    ExitCode::SUCCESS
}

fn payload_spawn_sleep(args: &[String]) -> ExitCode {
    let secs = args.first().cloned().unwrap_or_else(|| "60".to_owned());
    let exe = env::current_exe().unwrap_or_default();
    match Command::new(exe).arg("payload-sleep").arg(&secs).spawn() {
        Ok(child) => {
            println!("CHILD:{}", child.id());
            let _ = std::io::stdout().flush();
            payload_sleep(&[secs])
        }
        Err(e) => {
            println!("SPAWN-FAILED {e}");
            ExitCode::from(1)
        }
    }
}

fn payload_marker(_args: &[String]) -> ExitCode {
    println!("TIER2-GUEST-MARKER-OK");
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

fn parse_run_args(args: &[String]) -> Result<RunConfig, String> {
    let mut profile_name: Option<String> = None;
    let mut guest_dir: Option<String> = None;
    let mut writable_dir: Option<String> = None;
    let mut timeout_ms: u64 = 10_000;
    let mut memory_bytes: u64 = 0;
    let mut max_output_bytes: usize = 65_536;
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let mut index = 0;
    let mut argv: Vec<String> = Vec::new();
    while index < args.len() {
        let arg = &args[index];
        match arg.as_str() {
            "--" => {
                argv = args[index + 1..].to_vec();
                break;
            }
            "--profile-name" => {
                index += 1;
                profile_name = args.get(index).cloned();
            }
            "--guest-dir" => {
                index += 1;
                guest_dir = args.get(index).cloned();
            }
            "--writable-dir" => {
                index += 1;
                writable_dir = args.get(index).cloned();
            }
            "--timeout-ms" => {
                index += 1;
                timeout_ms = args
                    .get(index)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "invalid --timeout-ms".to_owned())?;
            }
            "--memory-bytes" => {
                index += 1;
                memory_bytes = args
                    .get(index)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "invalid --memory-bytes".to_owned())?;
            }
            "--max-output-bytes" => {
                index += 1;
                max_output_bytes = args
                    .get(index)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "invalid --max-output-bytes".to_owned())?;
            }
            "--env" => {
                index += 1;
                let kv = args
                    .get(index)
                    .ok_or_else(|| "missing --env value".to_owned())?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| "--env must be KEY=VALUE".to_owned())?;
                extra_env.push((k.to_owned(), v.to_owned()));
            }
            other => return Err(format!("unknown run flag: {other}")),
        }
        index += 1;
    }
    let profile_name = profile_name.ok_or_else(|| "missing --profile-name".to_owned())?;
    if profile_name.is_empty()
        || profile_name.len() > 128
        || !profile_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Err("invalid --profile-name".to_owned());
    }
    let guest_dir = guest_dir.ok_or_else(|| "missing --guest-dir".to_owned())?;
    if argv.is_empty() {
        return Err("missing guest argv after --".to_owned());
    }
    Ok(RunConfig {
        profile_name,
        guest_dir,
        writable_dir,
        timeout_ms,
        memory_bytes,
        max_output_bytes,
        env: extra_env,
        argv,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => match parse_run_args(&args[1..]) {
            Ok(cfg) => run_launcher(cfg),
            Err(e) => fail(e),
        },
        Some("payload-read") => payload_read(&args[1..]),
        Some("payload-env") => payload_env(&args[1..]),
        Some("payload-net") => payload_net(&args[1..]),
        Some("payload-pipe") => payload_pipe(&args[1..]),
        Some("payload-handles") => payload_handles(&args[1..]),
        Some("payload-sleep") => payload_sleep(&args[1..]),
        Some("payload-spawn-sleep") => payload_spawn_sleep(&args[1..]),
        Some("payload-marker") => payload_marker(&args[1..]),
        _ => {
            eprintln!(
                "usage: tier2-appcontainer run --profile-name NAME --guest-dir DIR \
                 [--writable-dir DIR] [--timeout-ms N] [--memory-bytes N] \
                 [--max-output-bytes N] [--env K=V]... -- EXE ARGS..."
            );
            eprintln!("       tier2-appcontainer payload-read|payload-env|payload-net|payload-pipe|payload-handles|payload-sleep|payload-spawn-sleep|payload-marker ...");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_win32() {
        assert_eq!(std::mem::size_of::<StartupInfoW>(), 104);
        assert_eq!(std::mem::size_of::<StartupInfoExW>(), 112);
        assert_eq!(std::mem::size_of::<SecurityCapabilities>(), 24);
        assert_eq!(std::mem::size_of::<JobExtendedLimitInformation>(), 144);
    }

    #[test]
    fn quoting_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg("a b\\"), "\"a b\\\\\"");
        assert_eq!(quote_arg("a\\\"b"), "\"a\\\\\\\"b\"");
    }

    #[test]
    fn env_allowlist_admits_system_keys_and_rejects_secrets() {
        assert!(env_key_allowed("SystemRoot"));
        assert!(env_key_allowed("path"));
        assert!(env_key_allowed("LOCALAPPDATA"));
        assert!(!env_key_allowed("OPENROUTER_API_KEY"));
        assert!(!env_key_allowed("TIER2_HOST_SENTINEL"));
        assert!(!env_key_allowed("=C:"));
        assert!(!env_key_allowed(""));
    }

    #[test]
    fn profile_name_validation_rejects_path_traversal() {
        let base = [
            "run".to_owned(),
            "--profile-name".to_owned(),
            "tono-tier2-0123456789abcdef".to_owned(),
            "--guest-dir".to_owned(),
            ".".to_owned(),
            "--".to_owned(),
            "payload-marker".to_owned(),
        ];
        assert!(parse_run_args(&base[1..]).is_ok());
        let mut bad = base.clone();
        bad[2] = "..\\evil".to_owned();
        assert!(parse_run_args(&bad[1..]).is_err());
    }
}
