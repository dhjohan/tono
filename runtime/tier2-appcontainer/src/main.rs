//! Tier 2 Windows AppContainer launcher and payload probe.
//!
//! `docs/tier2-os-sandbox-spec.md` §4.2 and ADR 0005 §3: a native-bound guest
//! runs as a direct child in a per-launch AppContainer profile (deleted on
//! exit) with no broad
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
//! over userenv/advapi32/kernel32 so no fetched crate enters the supply chain.

use std::env;
use std::ffi::{c_void, OsStr};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Win32 bindings (userenv / advapi32 / kernel32, bound directly)
// ---------------------------------------------------------------------------

type Bool = i32;
type Handle = *mut c_void;
type HResult = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

const ERROR_SUCCESS: u32 = 0;
const ERROR_BROKEN_PIPE: u32 = 109;
/// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS): the named profile already exists.
const HRESULT_ALREADY_EXISTS: HResult = 0x800700B7u32 as i32;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const FILE_TYPE_PIPE: u32 = 3;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000d;

const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const STILL_ACTIVE: u32 = 259;

const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
const PROCESS_VM_READ: u32 = 0x0010;
const OPEN_EXISTING: u32 = 3;
const STD_INPUT_HANDLE_ID: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE_ID: u32 = -11i32 as u32;
const STD_ERROR_HANDLE_ID: u32 = -12i32 as u32;

const JOB_OBJECT_LIMIT_PROCESS_TIME: u32 = 0x0000_0002;
const JOB_OBJECT_LIMIT_JOB_TIME: u32 = 0x0000_0004;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: i32 = 1;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const ACTIVE_PROCESS_LIMIT: u32 = 8;
const TERMINATION_WAIT_MS: u32 = 5_000;
const FINAL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CHUNKS_PER_DRAIN: usize = 16;

const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const SE_FILE_OBJECT: u32 = 1;
const GRANT_ACCESS: u32 = 1;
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
#[derive(Default)]
struct ProcessHandleTableEntryInfo {
    handle_value: Handle,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct ProcessHandleSnapshotInformation {
    number_of_handles: usize,
    reserved: usize,
    handles: [ProcessHandleTableEntryInfo; 1],
}

#[repr(C)]
#[derive(Default)]
struct JobBasicAccountingInformation {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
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

#[link(name = "userenv")]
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
    fn DeleteAppContainerProfile(app_container_name: *const u16) -> HResult;
}

#[link(name = "advapi32")]
extern "system" {
    fn FreeSid(sid: *mut c_void) -> *mut c_void;
    fn OpenProcessToken(process: Handle, desired_access: u32, out_token: *mut Handle) -> Bool;
    fn GetNamedSecurityInfoW(
        object_name: *mut u16,
        object_type: u32,
        info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        security_descriptor: *mut *mut c_void,
    ) -> u32;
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
}

#[link(name = "kernel32")]
extern "system" {
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(block: *const u16) -> Bool;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn CreatePipe(read: *mut Handle, write: *mut Handle, attrs: *const SecurityAttributes) -> Bool;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> Bool;
    fn GetFileType(handle: Handle) -> u32;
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
    fn TerminateJobObject(job: Handle, exit_code: u32) -> Bool;
    fn ResumeThread(thread: Handle) -> u32;
    fn CreateJobObjectW(attrs: *const SecurityAttributes, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        info_class: i32,
        info: *const c_void,
        info_len: u32,
    ) -> Bool;
    fn QueryInformationJobObject(
        job: Handle,
        info_class: i32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> Bool;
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

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        information_class: u32,
        information: *mut c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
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
// ERROR_ENVVAR_NOT_FOUND (203) under the security-capabilities attribute,
// including when the OS's own block is passed verbatim. A NULL block succeeds
// and lets the OS apply AppContainer profile redirections itself. The launcher
// therefore scrubs its OWN environment before any child exists and preserves
// the measured NULL-child-block behavior.

const MAX_ENVIRONMENT_BLOCK_CHARS: usize = 1_048_576;
const MAX_EXTRA_ENV_VALUE_CHARS: usize = 4_096;

/// Is `name` a non-identifying system variable allowed to cross into the child?
fn env_key_allowed(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('=')
        && SYSTEM_ENV_KEYS
            .iter()
            .any(|key| key.eq_ignore_ascii_case(name))
}

/// Caller extras use a deliberately narrow grammar. In addition to excluding
/// host/system variables, reject names commonly used for credentials or host
/// identity. This does not make arbitrary secret values safe; trusted wrapper
/// code must still pass only non-sensitive scenario data.
fn extra_env_key_allowed(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("TIER2_") else {
        return false;
    };
    if suffix.is_empty()
        || name.len() > 64
        || !suffix
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return false;
    }
    const DENIED_NAME_PARTS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "COOKIE",
        "SESSION",
        "PRIVATE",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "HOST",
        "USER",
        "PROFILE",
        "HOME",
        "APPDATA",
        "SYSTEMROOT",
        "WINDIR",
        "PATH",
        "TEMP",
        "TMP",
    ];
    !DENIED_NAME_PARTS.iter().any(|denied| name.contains(denied))
}

fn validate_extra_env(key: &str, value: &str) -> Result<(), String> {
    if !extra_env_key_allowed(key) {
        return Err("--env requires a safe TIER2_[A-Z0-9_]+ name".to_owned());
    }
    if value.chars().count() > MAX_EXTRA_ENV_VALUE_CHARS
        || value
            .chars()
            .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
    {
        return Err(format!("invalid value for --env {key}"));
    }
    Ok(())
}

/// Extract a variable name from an OS environment entry. Hidden per-drive
/// current-directory entries have the form `=C:=C:\\path`; their name is `=C:`.
fn environment_entry_name(entry: &str) -> Option<&str> {
    let first_equals = entry.find('=')?;
    if first_equals == 0 {
        let relative_second = entry[1..].find('=')?;
        Some(&entry[..relative_second + 1])
    } else {
        Some(&entry[..first_equals])
    }
}

struct EnvironmentBlock(*mut u16);

impl EnvironmentBlock {
    fn free(mut self) -> Result<(), String> {
        let ok = unsafe { FreeEnvironmentStringsW(self.0) };
        if ok == 0 {
            return Err(last_error("FreeEnvironmentStringsW failed"));
        }
        self.0 = std::ptr::null_mut();
        Ok(())
    }
}

impl Drop for EnvironmentBlock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let ok = unsafe { FreeEnvironmentStringsW(self.0) };
            if ok == 0 {
                let error = last_error("FreeEnvironmentStringsW(drop) failed");
                eprintln!("tier2-appcontainer: {error}");
            }
        }
    }
}

/// Names present in this process's OS environment block, in block order.
/// Enumeration and decoding are fail-closed so a malformed block cannot turn
/// into a partially scrubbed child environment.
fn os_env_names() -> Result<Vec<String>, String> {
    let raw = unsafe { GetEnvironmentStringsW() };
    if raw.is_null() {
        return Err(last_error("GetEnvironmentStringsW failed"));
    }
    let block = EnvironmentBlock(raw);
    let names_result = (|| {
        let mut names = Vec::new();
        let mut offset = 0usize;
        loop {
            if offset >= MAX_ENVIRONMENT_BLOCK_CHARS {
                return Err("environment block exceeds inspection bound".to_owned());
            }
            let start = offset;
            while unsafe { *raw.add(offset) } != 0 {
                offset += 1;
                if offset >= MAX_ENVIRONMENT_BLOCK_CHARS {
                    return Err("unterminated environment block entry".to_owned());
                }
            }
            if offset == start {
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(raw.add(start), offset - start) };
            let text = String::from_utf16(slice)
                .map_err(|_| "environment entry is not valid UTF-16".to_owned())?;
            let name = environment_entry_name(&text)
                .ok_or_else(|| "malformed environment entry".to_owned())?;
            names.push(name.to_owned());
            offset += 1;
        }
        Ok(names)
    })();
    block.free()?;
    names_result
}

fn set_environment(name: &str, value: Option<&str>) -> Result<(), String> {
    let wide_name = wide(name);
    let wide_value = value.map(wide);
    let value_ptr = wide_value.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    let ok = unsafe { SetEnvironmentVariableW(wide_name.as_ptr(), value_ptr) };
    if ok == 0 {
        return Err(last_error("SetEnvironmentVariableW failed"));
    }
    Ok(())
}

/// Delete every non-allowlisted variable, including hidden per-drive entries,
/// pin PATH, and replace TEMP/TMP with a sandbox-owned location when supplied.
fn scrub_own_environment(
    extra: &[(String, String)],
    writable_dir: Option<&Path>,
    guest_dir: &Path,
) -> Result<(), String> {
    for (key, value) in extra {
        validate_extra_env(key, value)?;
    }
    for name in os_env_names()? {
        if !env_key_allowed(&name) {
            set_environment(&name, None)?;
        }
    }
    set_environment("PATH", Some(r"C:\Windows\System32;C:\Windows"))?;
    let environment_path = |path: &Path| -> Result<String, String> {
        let text = path
            .to_str()
            .ok_or_else(|| "sandbox path is not valid Unicode".to_owned())?;
        if let Some(drive_path) = text.strip_prefix(r"\\?\") {
            if drive_path.as_bytes().get(1) == Some(&b':') {
                return Ok(drive_path.to_owned());
            }
        }
        if let Some(unc_path) = text.strip_prefix(r"\\?\UNC\") {
            return Ok(format!(r"\\{unc_path}"));
        }
        Ok(text.to_owned())
    };
    let writable = writable_dir.map(environment_path).transpose()?;
    set_environment("TEMP", writable.as_deref())?;
    set_environment("TMP", writable.as_deref())?;

    // CreateProcessAsUserW's measured NULL-block path requires profile values
    // to exist while the OS performs AppContainer redirection. Supply only
    // sandbox-owned values rather than re-admitting host profile paths.
    let profile_root = match &writable {
        Some(path) => path.clone(),
        None => environment_path(guest_dir)?,
    };
    for key in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "PUBLIC"] {
        set_environment(key, Some(&profile_root))?;
    }
    for (key, value) in extra {
        set_environment(key, Some(value))?;
    }
    Ok(())
}

/// System execution variables retained from the launcher. Host identity,
/// user-profile, logon, APPDATA/LOCALAPPDATA, and home-directory variables are
/// intentionally absent and are deleted before spawn.
const SYSTEM_ENV_KEYS: &[&str] = &[
    "ALLUSERSPROFILE",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ComSpec",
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
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "windir",
];

fn win32_error(message: &str, code: u32) -> String {
    format!("{message} (win32 error {code})")
}

/// Capture GetLastError in the failing branch, before any other FFI or cleanup.
fn last_error(message: &str) -> String {
    let code = unsafe { GetLastError() };
    win32_error(message, code)
}

/// RAII handle wrapper. Drop observes close failures; explicit close paths use
/// `close` so failures can abort the launch instead of merely being diagnostic.
struct OwnedHandle(Handle);

impl OwnedHandle {
    fn raw(&self) -> Handle {
        self.0
    }

    fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    fn close(mut self) -> Result<(), String> {
        if !self.is_valid() {
            return Ok(());
        }
        let ok = unsafe { CloseHandle(self.0) };
        if ok == 0 {
            return Err(last_error("CloseHandle failed"));
        }
        self.0 = std::ptr::null_mut();
        Ok(())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            let ok = unsafe { CloseHandle(self.0) };
            if ok == 0 {
                let error = last_error("CloseHandle(drop) failed");
                eprintln!("tier2-appcontainer: {error}");
            }
        }
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// AppContainer SIDs are allocated by userenv and must be released with
/// FreeSid, not LocalFree.
struct OwnedSid(*mut c_void);

impl OwnedSid {
    fn raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

struct ProcAttributeList {
    _buffer: Vec<usize>,
    ptr: *mut c_void,
}

impl ProcAttributeList {
    fn new(count: u32) -> Result<Self, String> {
        let mut size = 0usize;
        let query_ok =
            unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size) };
        let query_error = unsafe { GetLastError() };
        if query_ok != 0 || size == 0 {
            return Err(win32_error(
                "InitializeProcThreadAttributeList size query failed",
                query_error,
            ));
        }
        let word_size = std::mem::size_of::<usize>();
        let words = size
            .checked_add(word_size - 1)
            .ok_or_else(|| "attribute list size overflow".to_owned())?
            / word_size;
        let mut buffer = vec![0usize; words];
        let ptr = buffer.as_mut_ptr().cast::<c_void>();
        let ok = unsafe { InitializeProcThreadAttributeList(ptr, count, 0, &mut size) };
        if ok == 0 {
            return Err(last_error("InitializeProcThreadAttributeList failed"));
        }
        Ok(Self {
            _buffer: buffer,
            ptr,
        })
    }

    fn update(&mut self, attribute: usize, value: *mut c_void, size: usize) -> Result<(), String> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.ptr,
                0,
                attribute,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error("UpdateProcThreadAttribute failed"));
        }
        Ok(())
    }
}

impl Drop for ProcAttributeList {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.ptr);
        }
    }
}

/// Host-observed disposition, Job Object accounting, and profile-cleanup
/// outcome for one launch, passed to the wrapper through a wrapper-owned
/// control file the guest cannot see (the path lives outside the sandbox
/// root and is never part of the guest environment).
struct JobAccounting {
    peak_process_memory: u64,
    peak_job_memory: u64,
    total_user_time: i64,
    total_kernel_time: i64,
    total_processes: u32,
    total_terminated_processes: u32,
}

fn job_accounting(job: Handle) -> Result<JobAccounting, String> {
    let mut extended = JobExtendedLimitInformation::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        QueryInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &mut extended as *mut JobExtendedLimitInformation as *mut c_void,
            std::mem::size_of::<JobExtendedLimitInformation>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(last_error("QueryInformationJobObject(extended) failed"));
    }
    let mut basic = JobBasicAccountingInformation::default();
    let ok = unsafe {
        QueryInformationJobObject(
            job,
            JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
            &mut basic as *mut JobBasicAccountingInformation as *mut c_void,
            std::mem::size_of::<JobBasicAccountingInformation>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(last_error("QueryInformationJobObject(accounting) failed"));
    }
    Ok(JobAccounting {
        peak_process_memory: extended.peak_process_memory_used as u64,
        peak_job_memory: extended.peak_job_memory_used as u64,
        total_user_time: basic.total_user_time,
        total_kernel_time: basic.total_kernel_time,
        total_processes: basic.total_processes,
        total_terminated_processes: basic.total_terminated_processes,
    })
}

/// Serialize the host-observed launch outcome as one JSON line. The schema is
/// intentionally closed: booleans, numbers, and a fixed disposition vocabulary
/// only, so a guest cannot smuggle content through it.
fn write_control_file(
    path: Option<&Path>,
    disposition: &str,
    exit_code: u32,
    accounting: &JobAccounting,
    profile_deleted: bool,
) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let payload = format!(
        "{{\"disposition\":\"{disposition}\",\"exitCode\":{exit_code},\"peakJobMemoryBytes\":{},\"peakProcessMemoryBytes\":{},\"totalUserTime100ns\":{},\"totalKernelTime100ns\":{},\"totalProcesses\":{},\"totalTerminatedProcesses\":{},\"profileDeleted\":{}}}\n",
        accounting.peak_job_memory,
        accounting.peak_process_memory,
        accounting.total_user_time,
        accounting.total_kernel_time,
        accounting.total_processes,
        accounting.total_terminated_processes,
        profile_deleted,
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("cannot create control file {}: {error}", path.display()))?;
    use std::io::Write as _;
    file.write_all(payload.as_bytes())
        .map_err(|error| format!("cannot write control file {}: {error}", path.display()))
}

/// Best-effort deletion of the per-launch AppContainer profile. Returns
/// whether the profile is confirmed gone; callers record the outcome in the
/// control evidence instead of failing silently.
fn delete_app_container_profile(profile_name: &str) -> bool {
    let name = wide(profile_name);
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    hr >= 0
}

// ---------------------------------------------------------------------------
// AppContainer profile and ACL grants
// ---------------------------------------------------------------------------

fn valid_profile_name(profile_name: &str) -> bool {
    !profile_name.is_empty()
        && profile_name.len() <= 64
        && profile_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

/// Derive (creating if needed) the AppContainer SID for `profile_name`.
fn container_sid(profile_name: &str) -> Result<OwnedSid, String> {
    if !valid_profile_name(profile_name) {
        return Err("invalid --profile-name".to_owned());
    }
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
    if hr >= 0 {
        if sid.is_null() {
            return Err("CreateAppContainerProfile returned a null SID".to_owned());
        }
        return Ok(OwnedSid(sid));
    }
    // Free an unexpected non-null failure output with the matching allocator.
    let _failed_sid = OwnedSid(sid);

    // Only ERROR_ALREADY_EXISTS may fall back to deriving the existing SID —
    // any other failure (access denied, quota, invalid state) is final.
    if hr != HRESULT_ALREADY_EXISTS {
        return Err(format!(
            "CreateAppContainerProfile failed (0x{hr:08x}); refusing to fall back to an existing profile"
        ));
    }
    let mut existing: *mut c_void = std::ptr::null_mut();
    let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut existing) };
    if hr2 < 0 || existing.is_null() {
        return Err(format!(
            "CreateAppContainerProfile reported the profile exists but DeriveAppContainerSidFromAppContainerName failed (0x{hr:08x} / 0x{hr2:08x})"
        ));
    }
    Ok(OwnedSid(existing))
}

/// Merge an inheriting grant into the existing DACL. The old ACL remains valid
/// until `security_descriptor` is dropped; unrelated ACEs are preserved.
fn grant_access_with_inheritance(
    path: &Path,
    sid: *mut c_void,
    access: u32,
    inheritance: u32,
) -> Result<(), String> {
    let mut path_wide = os_wide(path);
    let mut old_acl: *mut c_void = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_acl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let _security_descriptor = LocalAllocation(descriptor);
    if rc != ERROR_SUCCESS || descriptor.is_null() {
        return Err(format!(
            "GetNamedSecurityInfoW failed for {} (win32 error {rc})",
            path.display()
        ));
    }

    // For a SID trustee, ptstr_name points at the SID bytes themselves;
    // SetEntriesInAclW copies them into the merged ACL during the call.
    let entry = ExplicitAccessW {
        grf_access_permissions: access,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: inheritance,
        trustee: TrusteeW {
            multiple_trustee: std::ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_USER,
            ptstr_name: sid.cast::<u16>(),
        },
    };
    let mut new_acl: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { SetEntriesInAclW(1, &entry, old_acl, &mut new_acl) };
    let merged_acl = LocalAllocation(new_acl);
    if rc != ERROR_SUCCESS || new_acl.is_null() {
        return Err(format!(
            "SetEntriesInAclW failed for {} (win32 error {rc})",
            path.display()
        ));
    }
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null(),
            std::ptr::null(),
            merged_acl.0,
            std::ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW failed for {} (win32 error {rc})",
            path.display()
        ));
    }
    Ok(())
}

fn grant_access(path: &Path, sid: *mut c_void, access: u32) -> Result<(), String> {
    grant_access_with_inheritance(
        path,
        sid,
        access,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    )
}

// ---------------------------------------------------------------------------
// Launcher
// ---------------------------------------------------------------------------

struct RunConfig {
    profile_name: String,
    sandbox_root: Option<String>,
    guest_dir: String,
    writable_dir: Option<String>,
    timeout_ms: u64,
    cpu_seconds: u64,
    memory_bytes: u64,
    max_output_bytes: usize,
    inheritable_canary: Option<String>,
    control_file: Option<String>,
    env: Vec<(String, String)>,
    argv: Vec<String>,
}

struct ResolvedPaths {
    sandbox_root: PathBuf,
    guest_dir: PathBuf,
    writable_dir: Option<PathBuf>,
    executable: PathBuf,
}

#[derive(Clone, Copy)]
enum ExpectedPathType {
    Directory,
    File,
}

fn launcher_fail(message: String) -> u32 {
    eprintln!("tier2-appcontainer: {message}");
    2
}

fn exit_status_as_i32(status: u32) -> i32 {
    i32::from_ne_bytes(status.to_ne_bytes())
}

fn path_is_within(root: &Path, candidate: &Path) -> bool {
    candidate != root && candidate.starts_with(root)
}

fn validate_input_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("path must be absolute: {}", path.display()));
    }
    if path.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err("path contains a NUL character".to_owned());
    }
    if path
        .components()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(format!(
            "path contains non-canonical traversal components: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Validate the wrapper-owned control-file path. The file does not exist yet;
/// it must be absolute, NUL-free, and free of ADS syntax. It is created by the
/// launcher itself with `create_new` semantics, so it can never alias or
/// clobber an existing file.
fn validate_control_file(raw: &str) -> Result<String, String> {
    if raw.is_empty() || !std::path::Path::new(raw).is_absolute() {
        return Err("--control-file must be an absolute path".to_owned());
    }
    if raw.contains('\0') {
        return Err("--control-file contains a NUL character".to_owned());
    }
    if raw.matches(':').count() > 1 {
        return Err("--control-file must not contain ADS syntax".to_owned());
    }
    for segment in raw.split(['/', '\\']) {
        if segment == "." || segment == ".." {
            return Err("--control-file must not contain . or .. components".to_owned());
        }
    }
    Ok(raw.to_owned())
}

/// Reject reparse points in every supplied component before canonicalization.
/// Canonical containment checks below prevent lexical escapes. As with other
/// path-based std/Win32 checks, concurrent hostile directory mutation remains
/// outside this harness-only confinement claim.
fn reject_reparse_components(path: &Path) -> Result<(), String> {
    for component_path in path.ancestors() {
        let metadata = std::fs::symlink_metadata(component_path).map_err(|error| {
            format!(
                "cannot inspect path component {}: {error}",
                component_path.display()
            )
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "reparse point is not allowed in launcher paths: {}",
                component_path.display()
            ));
        }
    }
    Ok(())
}

fn canonical_existing(path: &Path, expected: ExpectedPathType) -> Result<PathBuf, String> {
    validate_input_path(path)?;
    reject_reparse_components(path)?;
    let canonical = std::fs::canonicalize(path)
        .map_err(|error| format!("cannot canonicalize {}: {error}", path.display()))?;
    validate_input_path(&canonical)?;
    let metadata = std::fs::metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect canonical path {}: {error}",
            canonical.display()
        )
    })?;
    let type_ok = match expected {
        ExpectedPathType::Directory => metadata.is_dir(),
        ExpectedPathType::File => metadata.is_file(),
    };
    if !type_ok {
        return Err(format!("path has the wrong type: {}", canonical.display()));
    }
    Ok(canonical)
}

fn resolve_paths(cfg: &RunConfig) -> Result<ResolvedPaths, String> {
    let guest_dir = canonical_existing(Path::new(&cfg.guest_dir), ExpectedPathType::Directory)?;
    let sandbox_root = match &cfg.sandbox_root {
        Some(root) => canonical_existing(Path::new(root), ExpectedPathType::Directory)?,
        None => guest_dir
            .parent()
            .ok_or_else(|| "guest directory has no wrapper-owned sandbox root".to_owned())?
            .to_path_buf(),
    };
    if sandbox_root.parent().is_none() {
        return Err("filesystem root cannot be used as the sandbox root".to_owned());
    }
    if !path_is_within(&sandbox_root, &guest_dir) {
        return Err("guest directory escapes the sandbox root".to_owned());
    }
    let writable_dir = cfg
        .writable_dir
        .as_ref()
        .map(|path| canonical_existing(Path::new(path), ExpectedPathType::Directory))
        .transpose()?;
    if let Some(writable) = &writable_dir {
        if !path_is_within(&sandbox_root, writable) {
            return Err("writable directory escapes the sandbox root".to_owned());
        }
        if writable == &guest_dir {
            return Err("guest and writable directories must be distinct".to_owned());
        }
    }
    let executable = canonical_existing(Path::new(&cfg.argv[0]), ExpectedPathType::File)?;
    if writable_dir
        .as_ref()
        .is_some_and(|writable| executable.starts_with(writable))
    {
        return Err("guest executable cannot be inside the writable directory".to_owned());
    }
    Ok(ResolvedPaths {
        sandbox_root,
        guest_dir,
        writable_dir,
        executable,
    })
}

fn job_limits(memory_bytes: u64, cpu_seconds: u64) -> Result<JobExtendedLimitInformation, String> {
    let memory = usize::try_from(memory_bytes)
        .map_err(|_| "--memory-bytes exceeds this platform's address size".to_owned())?;
    if memory == 0 {
        return Err("--memory-bytes must be greater than zero".to_owned());
    }
    let cpu_ticks = cpu_seconds
        .checked_mul(10_000_000)
        .and_then(|ticks| i64::try_from(ticks).ok())
        .ok_or_else(|| "invalid --cpu-seconds".to_owned())?;
    if cpu_ticks == 0 {
        return Err("--cpu-seconds must be greater than zero".to_owned());
    }
    let mut limits = JobExtendedLimitInformation::default();
    limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_PROCESS_TIME
        | JOB_OBJECT_LIMIT_JOB_TIME;
    limits.basic_limit_information.active_process_limit = ACTIVE_PROCESS_LIMIT;
    limits.basic_limit_information.per_process_user_time_limit = cpu_ticks;
    limits.basic_limit_information.per_job_user_time_limit = cpu_ticks;
    limits.process_memory_limit = memory;
    limits.job_memory_limit = memory;
    Ok(limits)
}

fn create_configured_job(cfg: &RunConfig) -> Result<OwnedHandle, String> {
    let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job_raw.is_null() || job_raw == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateJobObjectW failed"));
    }
    let job = OwnedHandle(job_raw);
    let limits = job_limits(cfg.memory_bytes, cfg.cpu_seconds)?;
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &limits as *const JobExtendedLimitInformation as *const c_void,
            std::mem::size_of::<JobExtendedLimitInformation>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetInformationJobObject failed"));
    }
    Ok(job)
}

fn set_handle_inheritance(handle: Handle, inherit: bool) -> Result<(), String> {
    let flags = if inherit { HANDLE_FLAG_INHERIT } else { 0 };
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags) };
    if ok == 0 {
        return Err(last_error("SetHandleInformation failed"));
    }
    Ok(())
}

fn create_standard_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
    let inheritable = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read_end: Handle = std::ptr::null_mut();
    let mut write_end: Handle = std::ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read_end, &mut write_end, &inheritable) };
    if ok == 0 {
        return Err(last_error("CreatePipe failed"));
    }
    let read = OwnedHandle(read_end);
    let write = OwnedHandle(write_end);
    if !read.is_valid() || !write.is_valid() {
        return Err("CreatePipe returned an invalid handle".to_owned());
    }
    Ok((read, write))
}

fn wait_for_single(handle: Handle, milliseconds: u32) -> Result<bool, String> {
    let result = unsafe { WaitForSingleObject(handle, milliseconds) };
    match result {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(last_error("WaitForSingleObject failed")),
        other => Err(format!(
            "WaitForSingleObject returned unexpected status {other}"
        )),
    }
}

struct ProcessGuard {
    process: OwnedHandle,
    primary_thread: OwnedHandle,
    armed: bool,
}

impl ProcessGuard {
    fn new(info: ProcessInformation) -> Self {
        let process = OwnedHandle(info.h_process);
        let armed = process.is_valid();
        Self {
            process,
            primary_thread: OwnedHandle(info.h_thread),
            armed,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if self.armed && self.process.is_valid() {
            let ok = unsafe { TerminateProcess(self.process.raw(), 1) };
            if ok == 0 {
                let error = last_error("TerminateProcess(guard) failed");
                eprintln!("tier2-appcontainer: {error}");
            }
            if let Err(error) =
                wait_for_single(self.process.raw(), TERMINATION_WAIT_MS).and_then(|exited| {
                    if exited {
                        Ok(())
                    } else {
                        Err("guarded process termination wait timed out".to_owned())
                    }
                })
            {
                eprintln!("tier2-appcontainer: {error}");
            }
        }
    }
}

fn wait_for_job_empty(job: Handle) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(u64::from(TERMINATION_WAIT_MS));
    loop {
        let mut accounting = JobBasicAccountingInformation::default();
        let mut returned = 0u32;
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                &mut accounting as *mut JobBasicAccountingInformation as *mut c_void,
                std::mem::size_of::<JobBasicAccountingInformation>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(last_error("QueryInformationJobObject failed"));
        }
        if accounting.active_processes == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "job still has {} active processes after termination",
                accounting.active_processes
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn stop_tree_and_wait(job: Handle, process: Handle, exit_code: u32) -> Result<(), String> {
    let ok = unsafe { TerminateJobObject(job, exit_code) };
    if ok == 0 {
        return Err(last_error("TerminateJobObject failed"));
    }
    if !wait_for_single(process, TERMINATION_WAIT_MS)? {
        return Err("bounded process termination wait expired".to_owned());
    }
    wait_for_job_empty(job)
}

fn checked_guest_exit_code(exit_code: u32) -> Result<u32, String> {
    if exit_code == STILL_ACTIVE {
        return Err("guest returned the reserved STILL_ACTIVE status".to_owned());
    }
    Ok(exit_code)
}

fn process_exit_code(process: Handle) -> Result<u32, String> {
    let mut exit_code = 0u32;
    let ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
    if ok == 0 {
        return Err(last_error("GetExitCodeProcess failed"));
    }
    checked_guest_exit_code(exit_code)
}

#[derive(Default)]
struct OutputCollector {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    cap: usize,
    exceeded: bool,
}

impl OutputCollector {
    fn remaining(&self) -> usize {
        self.cap
            .saturating_sub(self.stdout.len().saturating_add(self.stderr.len()))
    }

    fn append(&mut self, stream: OutputStream, bytes: &[u8]) {
        let keep = self.remaining().min(bytes.len());
        let target = match stream {
            OutputStream::Stdout => &mut self.stdout,
            OutputStream::Stderr => &mut self.stderr,
        };
        target.extend_from_slice(&bytes[..keep]);
        if keep != bytes.len() {
            self.exceeded = true;
        }
    }
}

#[derive(Clone, Copy)]
enum OutputStream {
    Stdout,
    Stderr,
}

#[derive(Default)]
struct PipeState {
    eof: bool,
}

/// Read a bounded number of nonblocking chunks. At most `cap` bytes are ever
/// retained across both streams; every additional byte sets `exceeded`, even
/// when the cap is zero or the extra data arrives after an early process exit.
fn read_available(
    handle: Handle,
    state: &mut PipeState,
    output: &mut OutputCollector,
    stream: OutputStream,
) -> Result<bool, String> {
    let mut read_any = false;
    if state.eof {
        return Ok(false);
    }
    for _ in 0..MAX_CHUNKS_PER_DRAIN {
        let mut available = 0u32;
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_BROKEN_PIPE {
                state.eof = true;
                break;
            }
            return Err(win32_error("PeekNamedPipe failed", code));
        }
        if available == 0 {
            break;
        }
        let to_read = available.min(8192);
        let mut buffer = [0u8; 8192];
        let mut read_back = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                to_read,
                &mut read_back,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_BROKEN_PIPE {
                state.eof = true;
                break;
            }
            return Err(win32_error("ReadFile failed", code));
        }
        if read_back == 0 {
            return Err("ReadFile made no progress on available pipe data".to_owned());
        }
        output.append(stream, &buffer[..read_back as usize]);
        read_any = true;
    }
    Ok(read_any)
}

fn run_launcher(mut cfg: RunConfig) -> u32 {
    let profile_name = cfg.profile_name.clone();
    let outcome = (|| {
        if cfg.argv.is_empty() || cfg.argv.iter().any(|arg| arg.contains('\0')) {
            return Err("empty guest argv or NUL in guest argument".to_owned());
        }
        let paths = resolve_paths(&cfg)?;
        cfg.argv[0] = paths
            .executable
            .to_str()
            .ok_or_else(|| "canonical executable path is not valid Unicode".to_owned())?
            .to_owned();
        let sid = container_sid(&cfg.profile_name)?;
        grant_access(&paths.guest_dir, sid.raw(), GENERIC_READ | GENERIC_EXECUTE)?;
        grant_access(&paths.executable, sid.raw(), GENERIC_READ | GENERIC_EXECUTE)?;
        if let Some(writable) = &paths.writable_dir {
            grant_access(
                writable,
                sid.raw(),
                GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
            )?;
        }
        scrub_own_environment(&cfg.env, paths.writable_dir.as_deref(), &paths.guest_dir)?;
        run_confined(&cfg, &paths, sid.raw())
    })();
    // run_confined deletes the profile on the paths that reach it; make sure
    // failure paths before or inside it also cannot strand profile state.
    let _ = delete_app_container_profile(&profile_name);
    match outcome {
        Ok(status) => status,
        Err(error) => launcher_fail(error),
    }
}

#[derive(Clone, Copy)]
enum Observation {
    NaturalExit,
    TimedOut,
    OutputLimit,
}

/// Forced exit code when the run did not close naturally.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ForcedExit {
    None,
    OutputLimit,
    Timeout,
}

/// Derive the reported disposition and forced exit code from the monitor's
/// observation and the output collector's final state. The byte cap can trip
/// after the monitor loop returns: a guest that exits just before the cap is
/// observed leaves `output.exceeded` set only by the post-exit drain. The
/// disposition and the exit code therefore come from one shared predicate and
/// can never disagree about how the run closed. Output-limit takes precedence
/// over timeout, matching the legacy exit-code contract (125 before 124).
///
/// Callers must not invoke this while the monitor itself failed: an `Err`
/// observation aborts the run before any control evidence is written.
fn close_disposition(
    observation: &Result<Observation, String>,
    output_exceeded: bool,
) -> (&'static str, ForcedExit) {
    let output_limit_hit = output_exceeded || matches!(observation, Ok(Observation::OutputLimit));
    let timed_out = matches!(observation, Ok(Observation::TimedOut));
    if output_limit_hit {
        ("output-limit", ForcedExit::OutputLimit)
    } else if timed_out {
        ("timeout", ForcedExit::Timeout)
    } else {
        ("natural", ForcedExit::None)
    }
}

fn monitor_process(
    process: Handle,
    stdout: Handle,
    stderr: Handle,
    stdout_state: &mut PipeState,
    stderr_state: &mut PipeState,
    output: &mut OutputCollector,
    timeout_ms: u64,
) -> Result<Observation, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        read_available(stdout, stdout_state, output, OutputStream::Stdout)?;
        read_available(stderr, stderr_state, output, OutputStream::Stderr)?;
        if output.exceeded {
            return Ok(Observation::OutputLimit);
        }
        if wait_for_single(process, 10)? {
            return Ok(Observation::NaturalExit);
        }
        if Instant::now() >= deadline {
            return if wait_for_single(process, 0)? {
                Ok(Observation::NaturalExit)
            } else {
                Ok(Observation::TimedOut)
            };
        }
    }
}

/// Drain and discard after termination with both a time bound and bounded
/// per-pass reads. There are no blocking reader threads or unguarded EOF waits.
fn drain_remaining(
    stdout: Handle,
    stderr: Handle,
    stdout_state: &mut PipeState,
    stderr_state: &mut PipeState,
    output: &mut OutputCollector,
) -> Result<(), String> {
    let deadline = Instant::now() + FINAL_DRAIN_TIMEOUT;
    while !stdout_state.eof || !stderr_state.eof {
        let stdout_progress = read_available(stdout, stdout_state, output, OutputStream::Stdout)?;
        let stderr_progress = read_available(stderr, stderr_state, output, OutputStream::Stderr)?;
        if stdout_state.eof && stderr_state.eof {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("bounded final output drain expired".to_owned());
        }
        if !stdout_progress && !stderr_progress {
            thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

fn create_inheritable_canary(path: &Path) -> Result<OwnedHandle, String> {
    let canonical = canonical_existing(path, ExpectedPathType::File)?;
    let inheritable = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let name = os_wide(&canonical);
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            0,
            &inheritable as *const SecurityAttributes as *const c_void,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW(inheritable canary) failed"));
    }
    Ok(OwnedHandle(raw))
}

fn run_confined(cfg: &RunConfig, paths: &ResolvedPaths, sid: *mut c_void) -> Result<u32, String> {
    if !path_is_within(&paths.sandbox_root, &paths.guest_dir) {
        return Err("resolved guest directory is outside its sandbox root".to_owned());
    }

    // Configure all mandatory limits before process creation. Windows 10+
    // PROC_THREAD_ATTRIBUTE_JOB_LIST assigns the suspended child atomically;
    // there is no pre-assignment execution window and no fallback assignment.
    let job = create_configured_job(cfg)?;
    // Evidence-only canary: this handle is deliberately inheritable in the
    // launcher but omitted from HANDLE_LIST, so the guest must not see it.
    let _canary = match &cfg.inheritable_canary {
        Some(path) => {
            let handle = create_inheritable_canary(Path::new(path))?;
            let numeric = (handle.raw() as usize).to_string();
            set_environment("TIER2_CANARY_HANDLE", Some(&numeric))?;
            let canonical = canonical_existing(Path::new(path), ExpectedPathType::File)?;
            let canonical_text = canonical
                .to_str()
                .ok_or_else(|| "inheritable canary path is not valid Unicode".to_owned())?;
            set_environment("TIER2_CANARY_PATH", Some(canonical_text))?;
            Some(handle)
        }
        None => None,
    };

    // Exactly these three child ends are inheritable and present in HANDLE_LIST.
    let (stdin_read, stdin_write) = create_standard_pipe()?;
    let (stdout_read, stdout_write) = create_standard_pipe()?;
    let (stderr_read, stderr_write) = create_standard_pipe()?;
    set_handle_inheritance(stdin_read.raw(), true)?;
    set_handle_inheritance(stdin_write.raw(), false)?;
    set_handle_inheritance(stdout_read.raw(), false)?;
    set_handle_inheritance(stdout_write.raw(), true)?;
    set_handle_inheritance(stderr_read.raw(), false)?;
    set_handle_inheritance(stderr_write.raw(), true)?;
    let inherited_handles = [stdin_read.raw(), stdout_write.raw(), stderr_write.raw()];

    let mut token: Handle = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) };
    if ok == 0 {
        return Err(last_error("OpenProcessToken failed"));
    }
    let token = OwnedHandle(token);

    let security_capabilities = SecurityCapabilities {
        app_container_sid: sid,
        capabilities: std::ptr::null(),
        capability_count: 0,
        reserved: 0,
    };
    let job_handles = [job.raw()];
    let mut attributes = ProcAttributeList::new(3)?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited_handles.as_ptr() as *mut c_void,
        std::mem::size_of_val(&inherited_handles),
    )?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        &security_capabilities as *const SecurityCapabilities as *mut c_void,
        std::mem::size_of::<SecurityCapabilities>(),
    )?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_JOB_LIST,
        job_handles.as_ptr() as *mut c_void,
        std::mem::size_of_val(&job_handles),
    )?;

    let startup = StartupInfoExW {
        startup_info: StartupInfoW {
            cb: std::mem::size_of::<StartupInfoExW>() as u32,
            dw_flags: STARTF_USESTDHANDLES,
            h_std_input: stdin_read.raw(),
            h_std_output: stdout_write.raw(),
            h_std_error: stderr_write.raw(),
            ..Default::default()
        },
        lp_attribute_list: attributes.ptr,
    };
    let command_line_text = join_command_line(&cfg.argv);
    let mut command_line: Vec<u16> = command_line_text.encode_utf16().collect();
    command_line.push(0);
    let application = os_wide(&paths.executable);
    let cwd = os_wide(&paths.guest_dir);

    let mut process_info = ProcessInformation::default();
    let creation_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW;
    let created = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            creation_flags,
            std::ptr::null(),
            cwd.as_ptr(),
            &startup,
            &mut process_info,
        )
    };
    // Capture the creation error before attribute cleanup or handle operations.
    let creation_error = if created == 0 {
        Some(unsafe { GetLastError() })
    } else {
        None
    };
    let mut process_guard = ProcessGuard::new(process_info);
    drop(attributes);
    if let Some(code) = creation_error {
        return Err(win32_error(
            "CreateProcessAsUserW (AppContainer) failed",
            code,
        ));
    }
    if !process_guard.process.is_valid() || !process_guard.primary_thread.is_valid() {
        return Err("CreateProcessAsUserW returned invalid process handles".to_owned());
    }

    // No child-side pipe handle remains open in the launcher. Every explicit
    // close is checked; the armed guard prevents a suspended-process leak.
    stdin_read.close()?;
    stdout_write.close()?;
    stderr_write.close()?;
    stdin_write.close()?; // EOF on guest stdin.

    let previous_suspend_count = unsafe { ResumeThread(process_guard.primary_thread.raw()) };
    if previous_suspend_count == u32::MAX {
        return Err(last_error("ResumeThread failed"));
    }
    if previous_suspend_count != 1 {
        return Err(format!(
            "ResumeThread returned unexpected suspend count {previous_suspend_count}"
        ));
    }

    let mut output = OutputCollector {
        cap: cfg.max_output_bytes,
        ..Default::default()
    };
    let mut stdout_state = PipeState::default();
    let mut stderr_state = PipeState::default();
    let observation = monitor_process(
        process_guard.process.raw(),
        stdout_read.raw(),
        stderr_read.raw(),
        &mut stdout_state,
        &mut stderr_state,
        &mut output,
        cfg.timeout_ms,
    );
    let termination_status = match observation {
        Ok(Observation::OutputLimit) => 125,
        Ok(Observation::TimedOut) => 124,
        _ => 1,
    };

    // Terminate any remaining tree even after an early root exit, then observe
    // both root termination and an empty job with explicit bounded waits.
    let cleanup = stop_tree_and_wait(job.raw(), process_guard.process.raw(), termination_status);
    let drained = drain_remaining(
        stdout_read.raw(),
        stderr_read.raw(),
        &mut stdout_state,
        &mut stderr_state,
        &mut output,
    );
    let accounting = job_accounting(job.raw());
    // Per-launch profile: the process tree is gone by now, so the profile can
    // be removed before reporting. A failure is reported in the control
    // evidence rather than silently leaving profile state behind.
    let profile_deleted = delete_app_container_profile(&cfg.profile_name);
    let exit_status = process_exit_code(process_guard.process.raw());
    if exit_status.is_ok() {
        process_guard.disarm();
    }

    let mut errors = Vec::new();
    if let Err(error) = &observation {
        errors.push(error.clone());
    }
    if let Err(error) = cleanup {
        errors.push(error);
    }
    if let Err(error) = drained {
        errors.push(error);
    }
    if let Err(error) = &accounting {
        errors.push(error.clone());
    }
    let exit_status = match exit_status {
        Ok(status) => Some(status),
        Err(error) => {
            errors.push(error);
            None
        }
    };
    if let Err(error) = std::io::stdout().write_all(&output.stdout) {
        errors.push(format!("writing guest stdout failed: {error}"));
    }
    if let Err(error) = std::io::stderr().write_all(&output.stderr) {
        errors.push(format!("writing guest stderr failed: {error}"));
    }

    // A failed cleanup is never reported as the expected timeout/output-limit
    // disposition: the harness must fail rather than accept incomplete evidence.
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let accounting = accounting.map_err(|error| error.clone())?;
    // Disposition and exit code derive from one shared predicate (see
    // close_disposition): the control evidence and the process exit can never
    // disagree about how the run closed.
    let (disposition, forced_exit) = close_disposition(&observation, output.exceeded);
    let final_exit: u32 = match forced_exit {
        ForcedExit::OutputLimit => {
            eprintln!("__TIER2_OUTPUT_LIMIT__");
            125
        }
        ForcedExit::Timeout => {
            eprintln!("__TIER2_TIMEOUT__");
            124
        }
        ForcedExit::None => exit_status.ok_or_else(|| "missing guest exit status".to_owned())?,
    };
    write_control_file(
        cfg.control_file.as_deref().map(std::path::Path::new),
        disposition,
        final_exit,
        &accounting,
        profile_deleted,
    )?;
    Ok(final_exit)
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
                if let Err(error) = OwnedHandle(handle).close() {
                    eprintln!("tier2-appcontainer: {error}");
                    return ExitCode::from(1);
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
        !h.is_null() && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } == FILE_TYPE_PIPE
    };
    let stdout_ok = {
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE_ID) };
        !h.is_null() && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } == FILE_TYPE_PIPE
    };
    let stderr_ok = {
        let h = unsafe { GetStdHandle(STD_ERROR_HANDLE_ID) };
        !h.is_null() && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } == FILE_TYPE_PIPE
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

fn current_process_has_handle(target: Handle) -> Result<bool, String> {
    const PROCESS_HANDLE_INFORMATION: u32 = 51;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const MAX_HANDLE_SNAPSHOT_BYTES: u32 = 16 * 1024 * 1024;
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
        return Err(format!(
            "NtQueryInformationProcess size query failed (0x{initial:08x})"
        ));
    }
    // Handle tables can grow between the size query and snapshot. Retry with a
    // bounded larger buffer instead of accepting a partial snapshot.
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
                .filter(|size| *size <= MAX_HANDLE_SNAPSHOT_BYTES)
                .ok_or_else(|| "handle snapshot exceeds its size bound".to_owned())?;
            continue;
        }
        if status < 0 {
            return Err(format!("NtQueryInformationProcess failed (0x{status:08x})"));
        }
        let used = if returned == 0 { required } else { returned };
        let snapshot = unsafe { &*buffer.as_ptr().cast::<ProcessHandleSnapshotInformation>() };
        let header = std::mem::size_of::<ProcessHandleSnapshotInformation>()
            - std::mem::size_of::<ProcessHandleTableEntryInfo>();
        let available = (used as usize)
            .checked_sub(header)
            .ok_or_else(|| "handle snapshot returned a short header".to_owned())?
            / std::mem::size_of::<ProcessHandleTableEntryInfo>();
        if snapshot.number_of_handles > available || snapshot.number_of_handles > 65_536 {
            return Err("handle snapshot exceeds its returned buffer".to_owned());
        }
        let handles = snapshot.handles.as_ptr();
        for index in 0..snapshot.number_of_handles {
            let entry = unsafe { &*handles.add(index) };
            if entry.handle_value == target {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    Err("handle snapshot kept growing during capture".to_owned())
}

fn payload_handle_canary(_args: &[String]) -> ExitCode {
    let Some(raw) = env::var("TIER2_CANARY_HANDLE")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
    else {
        println!("CANARY-HANDLE-ERROR missing-handle-id");
        return ExitCode::from(2);
    };
    let handle = raw as Handle;
    match current_process_has_handle(handle) {
        Ok(false) => {
            println!("CANARY-HANDLE-DENIED");
            ExitCode::SUCCESS
        }
        Ok(true) => {
            println!("CANARY-HANDLE-PRESENT");
            ExitCode::from(1)
        }
        Err(error) => {
            println!("CANARY-HANDLE-ERROR {error}");
            ExitCode::from(2)
        }
    }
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

fn payload_output(args: &[String]) -> ExitCode {
    let count = args
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let chunk = [b'x'; 8192];
    let mut remaining = count;
    while remaining > 0 {
        let length = remaining.min(chunk.len());
        if std::io::stdout().write_all(&chunk[..length]).is_err() {
            return ExitCode::SUCCESS;
        }
        remaining -= length;
    }
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

fn payload_exit(args: &[String]) -> ExitCode {
    let status = args
        .first()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(98);
    std::process::exit(exit_status_as_i32(status));
}

fn payload_memory(args: &[String]) -> ExitCode {
    let megabytes = args
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(128);
    let mut chunks = Vec::new();
    for _ in 0..megabytes {
        let mut chunk = vec![0u8; 1024 * 1024];
        chunk[0] = 1;
        chunks.push(chunk);
    }
    println!("MEMORY-ALLOCATED:{}", chunks.len());
    let _ = std::io::stdout().flush();
    payload_sleep(&["5".to_owned()])
}

fn payload_cpu(_args: &[String]) -> ExitCode {
    println!("CPU-STARTED");
    let _ = std::io::stdout().flush();
    loop {
        std::hint::spin_loop();
    }
}

fn payload_fanout(args: &[String]) -> ExitCode {
    let count = args
        .first()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(16);
    let exe = env::current_exe().unwrap_or_default();
    let mut children = Vec::new();
    let mut limited = false;
    for _ in 0..count {
        match Command::new(&exe).arg("payload-sleep").arg("30").spawn() {
            Ok(child) => children.push(child),
            Err(_) => {
                limited = true;
                break;
            }
        }
    }
    println!("FANOUT:{} LIMITED:{}", children.len(), limited);
    let _ = std::io::stdout().flush();
    if limited {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

const MAX_TIMEOUT_MS: u64 = 3_600_000;
const MAX_CPU_SECONDS: u64 = 3_600;
const MAX_OUTPUT_BYTES_LIMIT: usize = 16 * 1024 * 1024;
const DEFAULT_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

fn parse_u64_flag(text: &str, flag: &str, minimum: u64, maximum: u64) -> Result<u64, String> {
    let value = text.parse::<u64>().map_err(|_| format!("invalid {flag}"))?;
    if value < minimum || value > maximum {
        return Err(format!("invalid {flag}"));
    }
    Ok(value)
}

fn parse_run_args(args: &[String]) -> Result<RunConfig, String> {
    let mut profile_name: Option<String> = None;
    let mut sandbox_root: Option<String> = None;
    let mut guest_dir: Option<String> = None;
    let mut writable_dir: Option<String> = None;
    let mut timeout_ms: u64 = 10_000;
    let mut cpu_seconds: Option<u64> = None;
    let mut memory_bytes: u64 = DEFAULT_MEMORY_BYTES;
    let mut max_output_bytes: usize = 65_536;
    let mut inheritable_canary: Option<String> = None;
    let mut control_file: Option<String> = None;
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
                profile_name = Some(
                    args.get(index)
                        .cloned()
                        .ok_or_else(|| "missing --profile-name value".to_owned())?,
                );
            }
            "--sandbox-root" => {
                index += 1;
                sandbox_root = Some(
                    args.get(index)
                        .cloned()
                        .ok_or_else(|| "missing --sandbox-root value".to_owned())?,
                );
            }
            "--guest-dir" => {
                index += 1;
                guest_dir = Some(
                    args.get(index)
                        .cloned()
                        .ok_or_else(|| "missing --guest-dir value".to_owned())?,
                );
            }
            "--writable-dir" => {
                index += 1;
                writable_dir = Some(
                    args.get(index)
                        .cloned()
                        .ok_or_else(|| "missing --writable-dir value".to_owned())?,
                );
            }
            "--timeout-ms" => {
                index += 1;
                timeout_ms = parse_u64_flag(
                    args.get(index)
                        .ok_or_else(|| "missing --timeout-ms value".to_owned())?,
                    "--timeout-ms",
                    1,
                    MAX_TIMEOUT_MS,
                )?;
            }
            "--cpu-seconds" => {
                index += 1;
                cpu_seconds = Some(parse_u64_flag(
                    args.get(index)
                        .ok_or_else(|| "missing --cpu-seconds value".to_owned())?,
                    "--cpu-seconds",
                    1,
                    MAX_CPU_SECONDS,
                )?);
            }
            "--memory-bytes" => {
                index += 1;
                memory_bytes = parse_u64_flag(
                    args.get(index)
                        .ok_or_else(|| "missing --memory-bytes value".to_owned())?,
                    "--memory-bytes",
                    1,
                    u64::MAX,
                )?;
                usize::try_from(memory_bytes)
                    .map_err(|_| "invalid --memory-bytes for this platform".to_owned())?;
            }
            "--max-output-bytes" => {
                index += 1;
                max_output_bytes = args
                    .get(index)
                    .ok_or_else(|| "missing --max-output-bytes value".to_owned())?
                    .parse::<usize>()
                    .map_err(|_| "invalid --max-output-bytes".to_owned())?;
                if max_output_bytes > MAX_OUTPUT_BYTES_LIMIT {
                    return Err("invalid --max-output-bytes".to_owned());
                }
            }
            "--inheritable-canary" => {
                index += 1;
                inheritable_canary = Some(
                    args.get(index)
                        .cloned()
                        .ok_or_else(|| "missing --inheritable-canary value".to_owned())?,
                );
            }
            "--control-file" => {
                index += 1;
                let path = args
                    .get(index)
                    .ok_or_else(|| "missing --control-file value".to_owned())?;
                control_file = Some(validate_control_file(path)?);
            }
            "--env" => {
                index += 1;
                let kv = args
                    .get(index)
                    .ok_or_else(|| "missing --env value".to_owned())?;
                let (key, value) = kv
                    .split_once('=')
                    .ok_or_else(|| "--env must be KEY=VALUE".to_owned())?;
                validate_extra_env(key, value)?;
                if extra_env.iter().any(|(existing, _)| existing == key) {
                    return Err(format!("duplicate --env {key}"));
                }
                extra_env.push((key.to_owned(), value.to_owned()));
            }
            other => return Err(format!("unknown run flag: {other}")),
        }
        index += 1;
    }
    let profile_name = profile_name.ok_or_else(|| "missing --profile-name".to_owned())?;
    if !valid_profile_name(&profile_name) {
        return Err("invalid --profile-name".to_owned());
    }
    let guest_dir = guest_dir.ok_or_else(|| "missing --guest-dir".to_owned())?;
    if argv.is_empty() || argv.iter().any(|arg| arg.contains('\0')) {
        return Err("missing guest argv or NUL in guest argument".to_owned());
    }
    let cpu_seconds = cpu_seconds.unwrap_or(timeout_ms.div_ceil(1000));
    // Validate the derived/default limits before any profile, ACL, or process work.
    job_limits(memory_bytes, cpu_seconds)?;
    Ok(RunConfig {
        profile_name,
        sandbox_root,
        guest_dir,
        writable_dir,
        timeout_ms,
        cpu_seconds,
        memory_bytes,
        max_output_bytes,
        inheritable_canary,
        control_file,
        env: extra_env,
        argv,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => {
            let status = match parse_run_args(&args[1..]) {
                Ok(cfg) => run_launcher(cfg),
                Err(error) => launcher_fail(error),
            };
            // ExitProcess receives the complete 32-bit status. In particular,
            // 256 and other multiples of 256 never collapse to false success.
            std::process::exit(exit_status_as_i32(status));
        }
        Some("payload-read") => payload_read(&args[1..]),
        Some("payload-env") => payload_env(&args[1..]),
        Some("payload-net") => payload_net(&args[1..]),
        Some("payload-pipe") => payload_pipe(&args[1..]),
        Some("payload-handles") => payload_handles(&args[1..]),
        Some("payload-handle-canary") => payload_handle_canary(&args[1..]),
        Some("payload-sleep") => payload_sleep(&args[1..]),
        Some("payload-spawn-sleep") => payload_spawn_sleep(&args[1..]),
        Some("payload-marker") => payload_marker(&args[1..]),
        Some("payload-output") => payload_output(&args[1..]),
        Some("payload-exit") => payload_exit(&args[1..]),
        Some("payload-memory") => payload_memory(&args[1..]),
        Some("payload-cpu") => payload_cpu(&args[1..]),
        Some("payload-fanout") => payload_fanout(&args[1..]),
        _ => {
            eprintln!(
                "usage: tier2-appcontainer run --profile-name NAME --guest-dir DIR \
                 [--sandbox-root DIR] [--writable-dir DIR] [--timeout-ms N] \
                 [--cpu-seconds N] [--memory-bytes N] [--max-output-bytes N] \
                 [--inheritable-canary FILE] [--control-file FILE] [--env TIER2_SAFE_NAME=VALUE]... -- EXE ARGS..."
            );
            eprintln!("       tier2-appcontainer payload-read|payload-env|payload-net|payload-pipe|payload-handles|payload-handle-canary|payload-sleep|payload-spawn-sleep|payload-marker|payload-output|payload-exit|payload-memory|payload-cpu|payload-fanout ...");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_run_args() -> Vec<String> {
        [
            "--profile-name",
            "tono-tier2-0123456789abcdef",
            "--guest-dir",
            ".",
            "--",
            "payload-marker",
        ]
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
    }

    #[test]
    fn struct_sizes_match_win32() {
        assert_eq!(std::mem::size_of::<StartupInfoW>(), 104);
        assert_eq!(std::mem::size_of::<StartupInfoExW>(), 112);
        assert_eq!(std::mem::size_of::<SecurityCapabilities>(), 24);
        assert_eq!(std::mem::size_of::<JobExtendedLimitInformation>(), 144);
        assert_eq!(std::mem::size_of::<JobBasicAccountingInformation>(), 48);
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
    fn environment_names_include_hidden_per_drive_entries() {
        assert_eq!(environment_entry_name("PATH=C:\\Windows"), Some("PATH"));
        assert_eq!(environment_entry_name("=C:=C:\\work"), Some("=C:"));
        assert_eq!(environment_entry_name("=D:=D:\\"), Some("=D:"));
        assert_eq!(environment_entry_name("=C:"), None);
        assert_eq!(environment_entry_name("nameless"), None);
    }

    #[test]
    fn env_allowlist_rejects_identity_profiles_secrets_and_hidden_entries() {
        assert!(env_key_allowed("SystemRoot"));
        assert!(env_key_allowed("path"));
        assert!(!env_key_allowed("LOCALAPPDATA"));
        assert!(!env_key_allowed("APPDATA"));
        assert!(!env_key_allowed("USERPROFILE"));
        assert!(!env_key_allowed("USERNAME"));
        assert!(!env_key_allowed("COMPUTERNAME"));
        assert!(!env_key_allowed("OPENROUTER_API_KEY"));
        assert!(!env_key_allowed("TIER2_HOST_SENTINEL"));
        assert!(!env_key_allowed("=C:"));
        assert!(!env_key_allowed(""));
    }

    #[test]
    fn extra_env_grammar_is_narrow_and_fail_closed() {
        assert!(extra_env_key_allowed("TIER2_SCENARIO_ID"));
        assert!(extra_env_key_allowed("TIER2_GUEST_MARKER_2"));
        for denied in [
            "TIER2_HOST_SENTINEL",
            "TIER2_API_KEY",
            "TIER2_AUTH_TOKEN",
            "TIER2_USERPROFILE",
            "TIER2_temp",
            "tier2_SCENARIO",
            "TIER2_",
            "SYSTEMROOT",
            "PATH",
            "=C:",
        ] {
            assert!(!extra_env_key_allowed(denied), "admitted {denied}");
        }
        assert!(validate_extra_env("TIER2_SCENARIO_ID", "positive-1").is_ok());
        assert!(validate_extra_env("TIER2_SCENARIO_ID", "bad\nvalue").is_err());
        assert!(validate_extra_env("TIER2_SCENARIO_ID", "bad\0value").is_err());
    }

    #[test]
    fn combined_output_cap_handles_exact_zero_and_extra_bytes() {
        let mut output = OutputCollector {
            cap: 3,
            ..Default::default()
        };
        output.append(OutputStream::Stdout, b"ab");
        output.append(OutputStream::Stderr, b"c");
        assert!(!output.exceeded);
        assert_eq!(output.remaining(), 0);
        output.append(OutputStream::Stdout, b"d");
        assert!(output.exceeded);
        assert_eq!(output.stdout, b"ab");
        assert_eq!(output.stderr, b"c");

        let mut zero = OutputCollector::default();
        zero.append(OutputStream::Stderr, b"");
        assert!(!zero.exceeded);
        zero.append(OutputStream::Stderr, b"x");
        assert!(zero.exceeded);
        assert!(zero.stderr.is_empty());
    }

    #[test]
    fn job_limits_are_mandatory_and_cpu_units_are_checked() {
        let limits = job_limits(4096, 2).expect("valid limits");
        let flags = limits.basic_limit_information.limit_flags;
        for required in [
            JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_PROCESS_TIME,
            JOB_OBJECT_LIMIT_JOB_TIME,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        ] {
            assert_ne!(flags & required, 0);
        }
        assert_eq!(limits.process_memory_limit, 4096);
        assert_eq!(limits.job_memory_limit, 4096);
        assert_eq!(limits.basic_limit_information.active_process_limit, 8);
        assert_eq!(
            limits.basic_limit_information.per_job_user_time_limit,
            20_000_000
        );
        assert!(job_limits(0, 1).is_err());
        assert!(job_limits(4096, 0).is_err());
        assert!(job_limits(4096, u64::MAX).is_err());
    }

    #[test]
    fn full_guest_status_never_truncates_to_success() {
        assert_eq!(exit_status_as_i32(0), 0);
        assert_eq!(exit_status_as_i32(1), 1);
        assert_eq!(exit_status_as_i32(256), 256);
        assert_eq!(exit_status_as_i32(65_536), 65_536);
        assert_eq!(exit_status_as_i32(u32::MAX), -1);
        assert_eq!(checked_guest_exit_code(256), Ok(256));
        assert!(checked_guest_exit_code(STILL_ACTIVE).is_err());
    }

    #[test]
    fn sandbox_containment_is_component_aware() {
        let root = Path::new(r"C:\wrapper\sandbox");
        assert!(path_is_within(root, Path::new(r"C:\wrapper\sandbox\guest")));
        assert!(!path_is_within(root, root));
        assert!(!path_is_within(
            root,
            Path::new(r"C:\wrapper\sandbox-escape\guest")
        ));
        assert!(!path_is_within(root, Path::new(r"C:\wrapper\other")));
    }

    #[test]
    fn acl_grant_preserves_unrelated_explicit_aces() {
        let directory =
            std::env::temp_dir().join(format!("tono-tier2-acl-test-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create ACL fixture");
        let grant = Command::new("icacls")
            .arg(&directory)
            .args(["/grant", "*S-1-5-11:(OI)(CI)R"])
            .output()
            .expect("run icacls grant");
        assert!(grant.status.success(), "icacls grant failed");
        let sid = container_sid("tono-tier2-acl-unit-test").expect("container SID");
        grant_access(&directory, sid.raw(), GENERIC_READ | GENERIC_EXECUTE)
            .expect("merge AppContainer ACE");
        let acl = Command::new("icacls")
            .arg(&directory)
            .output()
            .expect("read merged DACL");
        assert!(acl.status.success(), "icacls read failed");
        let text = String::from_utf8_lossy(&acl.stdout);
        assert!(
            text.contains("Authenticated Users") || text.contains("S-1-5-11"),
            "unrelated explicit ACE was replaced: {text}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn profile_and_numeric_validation_cover_boundaries() {
        assert!(valid_profile_name(&"a".repeat(64)));
        assert!(!valid_profile_name(&"a".repeat(65)));
        assert!(!valid_profile_name("..\\evil"));
        assert!(parse_run_args(&base_run_args()).is_ok());

        let mut bad_profile = base_run_args();
        bad_profile[1] = "..\\evil".to_owned();
        assert!(parse_run_args(&bad_profile).is_err());

        for (flag, value) in [
            ("--memory-bytes", "0"),
            ("--timeout-ms", "0"),
            ("--cpu-seconds", "0"),
            ("--cpu-seconds", "3601"),
            ("--max-output-bytes", "16777217"),
        ] {
            let separator = base_run_args()
                .iter()
                .position(|arg| arg == "--")
                .expect("separator");
            let mut args = base_run_args();
            args.splice(separator..separator, [flag.to_owned(), value.to_owned()]);
            assert!(parse_run_args(&args).is_err(), "accepted {flag}={value}");
        }

        let separator = base_run_args()
            .iter()
            .position(|arg| arg == "--")
            .expect("separator");
        let mut zero_cap = base_run_args();
        zero_cap.splice(
            separator..separator,
            ["--max-output-bytes".to_owned(), "0".to_owned()],
        );
        assert_eq!(
            parse_run_args(&zero_cap)
                .expect("zero output cap is valid")
                .max_output_bytes,
            0
        );
    }

    #[test]
    fn close_disposition_locksteps_output_cap_and_observation() {
        // Cap tripped during monitoring: the observation already reports it.
        assert_eq!(
            close_disposition(&Ok(Observation::OutputLimit), false),
            ("output-limit", ForcedExit::OutputLimit)
        );
        // Cap tripped only in the post-exit drain: the disposition must still
        // report output-limit and force 125, never disagree with the exit code.
        // This is the regression the TIER2-OUTPUT-CAPPED case caught.
        assert_eq!(
            close_disposition(&Ok(Observation::NaturalExit), true),
            ("output-limit", ForcedExit::OutputLimit)
        );
        // Output-limit takes precedence over timeout (legacy 125 before 124).
        assert_eq!(
            close_disposition(&Ok(Observation::TimedOut), true),
            ("output-limit", ForcedExit::OutputLimit)
        );
        assert_eq!(
            close_disposition(&Ok(Observation::TimedOut), false),
            ("timeout", ForcedExit::Timeout)
        );
        assert_eq!(
            close_disposition(&Ok(Observation::NaturalExit), false),
            ("natural", ForcedExit::None)
        );
    }

    #[test]
    fn control_file_validation_rejects_bad_paths() {
        assert!(validate_control_file("").is_err());
        assert!(validate_control_file("relative\\path.json").is_err());
        assert!(validate_control_file("C:\\\\tmp\\bad:stream.json").is_err());
        assert!(validate_control_file("C:\\..\\evil.json").is_err());
        assert!(validate_control_file("C:\\tmp\\a\\..\\..\\b.json").is_err());
        assert!(validate_control_file("C:\\tmp\\.\\ok.json").is_err());
        assert!(validate_control_file("C:/tmp/../evil.json").is_err());
        assert!(validate_control_file("C:\\\\ok\\path.json").is_ok());
        assert!(validate_control_file("C:\\ok\\subdir\\..\\ok.json").is_err());
    }

    #[test]
    fn control_file_is_created_once_with_a_closed_schema() {
        let dir = std::env::temp_dir().join(format!("tier2-control-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("control.json");
        let path_text = path.to_str().expect("utf8 temp path").to_owned();
        let validated = validate_control_file(&path_text).expect("valid path");
        let accounting = JobAccounting {
            peak_process_memory: 1,
            peak_job_memory: 2,
            total_user_time: 3,
            total_kernel_time: 4,
            total_processes: 5,
            total_terminated_processes: 6,
        };
        write_control_file(Some(Path::new(&validated)), "natural", 7, &accounting, true)
            .expect("first write");
        let text = std::fs::read_to_string(&path).expect("read control file");
        assert_eq!(
            text,
            "{\"disposition\":\"natural\",\"exitCode\":7,\"peakJobMemoryBytes\":2,\"peakProcessMemoryBytes\":1,\"totalUserTime100ns\":3,\"totalKernelTime100ns\":4,\"totalProcesses\":5,\"totalTerminatedProcesses\":6,\"profileDeleted\":true}\n"
        );
        assert!(
            write_control_file(Some(Path::new(&validated)), "natural", 7, &accounting, true)
                .is_err(),
            "control file must not be rewritten once created"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
