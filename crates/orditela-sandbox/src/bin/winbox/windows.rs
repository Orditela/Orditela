//! The Windows confiner: `AppContainer` token isolation plus a
//! `Job Object` limit set, applied at process creation through the
//! Win32 security surface. All `unsafe` is confined to this module;
//! the rest of the workspace stays `unsafe`-free.
//!
//! Confinement model:
//! - `fs_scoped` — the child runs under a derived `AppContainer` SID.
//!   An AppContainer token may write only where its SID is ACL'd, so
//!   the only writable root is the domain root the confiner grants
//!   with an inheritable DACL entry; every other write is denied.
//! - `net_deny` — the same capability-less AppContainer token holds
//!   no `internetClient`/`privateNetworkClientServer` capability, so
//!   Winsock cannot reach even a same-host listener.
//! - `no_children` — the child is assigned to a Job Object with
//!   `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = 1 before it resumes; any
//!   process it spawns must join the job and cannot exceed the count.
//! - `scrub_env` — custody is upstream: the adapter replaces the
//!   confiner's environment before spawn, and the child inherits it.
#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use orditela_sandbox::{ResourceLimits, windows_job_memory_limit, windows_job_name};

// Win32 constants — stable ABI values documented in the SDK headers.
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;
const INFINITE: u32 = 0xFFFF_FFFF;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: u32 = 0x0002_0009;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_MEMORY_USAGE_INFORMATION: i32 = 28;
const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0000_0002;
const JOB_OBJECT_QUERY: u32 = 0x0000_0004;
const JOB_OBJECT_TERMINATE: u32 = 0x0000_0008;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const GENERIC_ALL: u32 = 0x1000_0000;
const GRANT_ACCESS: i32 = 1;
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 0x3;
const TRUSTEE_IS_SID: u32 = 0;
const TRUSTEE_IS_UNKNOWN: u32 = 0;
const ERROR_SUCCESS: u32 = 0;

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    reserved2: *mut u8,
    std_input: *mut core::ffi::c_void,
    std_output: *mut core::ffi::c_void,
    std_error: *mut core::ffi::c_void,
}

#[repr(C)]
struct StartupInfoExW {
    startup: StartupInfoW,
    attribute_list: *mut core::ffi::c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct ProcessInformation {
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut core::ffi::c_void,
    attributes: u32,
}

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut core::ffi::c_void,
    capabilities: *mut SidAndAttributes,
    capability_count: u32,
    reserved: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[allow(dead_code)]
struct JobObjectBasicLimitInformation {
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
#[allow(dead_code)]
struct JobObjectExtendedLimitInformation {
    basic: JobObjectBasicLimitInformation,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
#[allow(dead_code)]
struct JobObjectMemoryUsageInformation {
    job_memory: u64,
    peak_job_memory_used: u64,
}

#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[repr(C)]
struct TrusteeW {
    multiple_trustee: *mut core::ffi::c_void,
    multiple_trustee_operation: i32,
    trustee_form: u32,
    trustee_type: u32,
    name: *mut core::ffi::c_void,
}

#[repr(C)]
struct ExplicitAccessW {
    access_permissions: u32,
    access_mode: i32,
    inheritance: u32,
    trustee: TrusteeW,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attrs: *const core::ffi::c_void,
        thread_attrs: *const core::ffi::c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *const core::ffi::c_void,
        current_dir: *const u16,
        startup_info: *mut StartupInfoW,
        process_information: *mut ProcessInformation,
    ) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut core::ffi::c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut core::ffi::c_void,
        flags: u32,
        attribute: usize,
        value: *const core::ffi::c_void,
        size: usize,
        previous: *mut core::ffi::c_void,
        return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut core::ffi::c_void);
    fn DeriveAppContainerSidFromAppContainerName(
        name: *const u16,
        sid: *mut *mut core::ffi::c_void,
    ) -> i32;
    fn CreateJobObjectW(
        attributes: *const core::ffi::c_void,
        name: *const u16,
    ) -> *mut core::ffi::c_void;
    fn OpenJobObjectW(access: u32, inherit_handle: i32, name: *const u16)
    -> *mut core::ffi::c_void;
    fn QueryInformationJobObject(
        job: *mut core::ffi::c_void,
        info_class: i32,
        info: *mut core::ffi::c_void,
        info_size: u32,
        return_length: *mut u32,
    ) -> i32;
    fn SetInformationJobObject(
        job: *mut core::ffi::c_void,
        info_class: i32,
        info: *const core::ffi::c_void,
        info_size: u32,
    ) -> i32;
    fn AssignProcessToJobObject(
        job: *mut core::ffi::c_void,
        process: *mut core::ffi::c_void,
    ) -> i32;
    fn ResumeThread(thread: *mut core::ffi::c_void) -> u32;
    fn WaitForSingleObject(handle: *mut core::ffi::c_void, millis: u32) -> u32;
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn TerminateProcess(process: *mut core::ffi::c_void, code: u32) -> i32;
    fn TerminateJobObject(job: *mut core::ffi::c_void, code: u32) -> i32;
    fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn LocalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetNamedSecurityInfoW(
        name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut core::ffi::c_void,
        group: *mut *mut core::ffi::c_void,
        dacl: *mut *mut core::ffi::c_void,
        sacl: *mut *mut core::ffi::c_void,
        security_descriptor: *mut *mut core::ffi::c_void,
    ) -> u32;
    fn SetEntriesInAclW(
        count: u32,
        list: *const ExplicitAccessW,
        old_acl: *const core::ffi::c_void,
        new_acl: *mut *mut core::ffi::c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *const core::ffi::c_void,
        group: *const core::ffi::c_void,
        dacl: *const core::ffi::c_void,
        sacl: *const core::ffi::c_void,
    ) -> u32;
    fn FreeSid(sid: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

fn wide_unterminated(text: &OsStr) -> Vec<u16> {
    text.encode_wide().collect()
}

/// The AppContainer name for a placement: stable per writable root so
/// the derived SID — and therefore the DACL grant — is reproducible.
fn container_name(root: Option<&Path>) -> OsString {
    let basis = root
        .map(|root| root.to_string_lossy().into_owned())
        .unwrap_or_else(|| "none".to_owned());
    // FNV-1a over the UTF-8 basis: deterministic, name-legal hex.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in basis.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    OsString::from(format!("orditela-{hash:016x}"))
}

/// Derive the `AppContainer` SID for `name`. The returned pointer is a
/// live `PSID` freed with `FreeSid`.
fn derive_sid(name: &OsStr) -> Result<*mut core::ffi::c_void, ()> {
    let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
    let name = wide(name);
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr < 0 || sid.is_null() {
        Err(())
    } else {
        Ok(sid)
    }
}

/// Grant `sid` an inheritable full-control DACL entry on `root` — the
/// only writable location an `fs_scoped` placement receives.
fn grant_root(root: &Path, sid: *mut core::ffi::c_void) -> Result<(), ()> {
    let path = wide(root.as_os_str());
    let mut old_dacl: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
    let got = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if got != ERROR_SUCCESS {
        return Err(());
    }
    let access = ExplicitAccessW {
        access_permissions: GENERIC_ALL,
        access_mode: GRANT_ACCESS,
        inheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        trustee: TrusteeW {
            multiple_trustee: std::ptr::null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            name: sid,
        },
    };
    let mut new_dacl: *mut core::ffi::c_void = std::ptr::null_mut();
    let built = unsafe { SetEntriesInAclW(1, &access, old_dacl, &mut new_dacl) };
    if built != ERROR_SUCCESS {
        unsafe { LocalFree(descriptor) };
        return Err(());
    }
    let applied = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null(),
            std::ptr::null(),
            new_dacl,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(new_dacl);
        LocalFree(descriptor);
    }
    if applied == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(())
    }
}

/// The Job Object the confined process is assigned to before resume.
/// `KILL_ON_JOB_CLOSE` makes the confiner's own death — or a host's
/// `kill` of it — terminate everything inside the job.
fn create_job(
    no_children: bool,
    limits: ResourceLimits,
    owner_pid: u32,
) -> Result<*mut core::ffi::c_void, ()> {
    limits.validate().map_err(|_| ())?;
    let name_text = windows_job_name(owner_pid);
    let name = wide(OsStr::new(&name_text));
    let job = unsafe { CreateJobObjectW(std::ptr::null(), name.as_ptr()) };
    if job.is_null() {
        return Err(());
    }
    let mut info = JobObjectExtendedLimitInformation {
        basic: JobObjectBasicLimitInformation {
            per_process_user_time_limit: 0,
            per_job_user_time_limit: 0,
            limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            minimum_working_set_size: 0,
            maximum_working_set_size: 0,
            active_process_limit: 0,
            affinity: 0,
            priority_class: 0,
            scheduling_class: 0,
        },
        io: IoCounters {
            read_operation_count: 0,
            write_operation_count: 0,
            other_operation_count: 0,
            read_transfer_count: 0,
            write_transfer_count: 0,
            other_transfer_count: 0,
        },
        process_memory_limit: 0,
        job_memory_limit: 0,
        peak_process_memory_used: 0,
        peak_job_memory_used: 0,
    };
    if let Some(memory_limit) = windows_job_memory_limit(limits) {
        let Ok(memory_limit) = usize::try_from(memory_limit) else {
            unsafe { CloseHandle(job) };
            return Err(());
        };
        info.basic.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.job_memory_limit = memory_limit;
    }
    let active_limit = if no_children {
        Some(1)
    } else {
        match limits.max_pids {
            Some(limit) => {
                let Ok(limit) = u32::try_from(limit) else {
                    unsafe { CloseHandle(job) };
                    return Err(());
                };
                Some(limit)
            }
            None => None,
        }
    };
    if let Some(limit) = active_limit {
        info.basic.limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic.active_process_limit = limit.max(1);
    }
    let applied = unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const JobObjectExtendedLimitInformation as *const core::ffi::c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if applied == 0 {
        unsafe { CloseHandle(job) };
        return Err(());
    }
    Ok(job)
}

fn query_extended_limits(
    job: *mut core::ffi::c_void,
) -> Result<JobObjectExtendedLimitInformation, ()> {
    let mut info = std::mem::MaybeUninit::<JobObjectExtendedLimitInformation>::zeroed();
    let queried = unsafe {
        QueryInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if queried == 0 {
        Err(())
    } else {
        // SAFETY: QueryInformationJobObject initialized the complete struct.
        Ok(unsafe { info.assume_init() })
    }
}

fn query_memory_usage(job: *mut core::ffi::c_void) -> Result<JobObjectMemoryUsageInformation, ()> {
    let mut info = std::mem::MaybeUninit::<JobObjectMemoryUsageInformation>::zeroed();
    let queried = unsafe {
        QueryInformationJobObject(
            job,
            JOB_OBJECT_MEMORY_USAGE_INFORMATION,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<JobObjectMemoryUsageInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if queried == 0 {
        Err(())
    } else {
        // SAFETY: QueryInformationJobObject initialized the complete struct.
        Ok(unsafe { info.assume_init() })
    }
}

fn open_job_with_access(owner_pid: u32, access: u32) -> Result<*mut core::ffi::c_void, ()> {
    let name_text = windows_job_name(owner_pid);
    let name = wide(OsStr::new(&name_text));
    let job = unsafe { OpenJobObjectW(access, 0, name.as_ptr()) };
    if job.is_null() { Err(()) } else { Ok(job) }
}

fn open_job(owner_pid: u32) -> Result<*mut core::ffi::c_void, ()> {
    open_job_with_access(owner_pid, JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_QUERY)
}

fn parse_u64_option(value: &str) -> Result<Option<u64>, String> {
    if value == "max" {
        Ok(None)
    } else {
        value
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid numeric resource value {value}"))
    }
}

fn apply_job_control(
    job: *mut core::ffi::c_void,
    mut limits: ResourceLimits,
    no_children: bool,
) -> Result<(), ()> {
    limits.validate().map_err(|_| ())?;
    if no_children {
        // Child denial is an isolation invariant, not a tunable resource. A
        // complete resource update must never reopen the process tree.
        limits.max_pids = Some(match limits.max_pids {
            Some(limit) => limit.min(1),
            None => 1,
        });
    }
    let mut info = query_extended_limits(job)?;
    let mut flags = info.basic.limit_flags | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(memory_limit) = windows_job_memory_limit(limits) {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.job_memory_limit = usize::try_from(memory_limit).map_err(|_| ())?;
    } else {
        flags &= !JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.job_memory_limit = 0;
    }
    if let Some(active) = limits.max_pids {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic.active_process_limit = u32::try_from(active).map_err(|_| ())?.max(1);
    } else {
        flags &= !JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic.active_process_limit = 0;
    }
    info.basic.limit_flags = flags;
    let applied = unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const JobObjectExtendedLimitInformation as *const core::ffi::c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if applied == 0 { Err(()) } else { Ok(()) }
}

fn job_control(args: &[String]) -> ExitCode {
    let Some(owner) = args.get(1).and_then(|pid| pid.parse::<u32>().ok()) else {
        eprintln!("orditela-winbox: --job-control takes an owner pid");
        return ExitCode::from(64);
    };
    let mut limits = ResourceLimits::NONE;
    let mut no_children = false;
    for arg in &args[2..] {
        if let Some(value) = arg.strip_prefix("--memory-soft=") {
            match parse_u64_option(value) {
                Ok(value) => limits.memory_soft_cap_bytes = value,
                Err(error) => {
                    eprintln!("orditela-winbox: {error}");
                    return ExitCode::from(64);
                }
            }
        } else if let Some(value) = arg.strip_prefix("--memory-hard=") {
            match parse_u64_option(value) {
                Ok(value) => limits.memory_hard_cap_bytes = value,
                Err(error) => {
                    eprintln!("orditela-winbox: {error}");
                    return ExitCode::from(64);
                }
            }
        } else if let Some(value) = arg.strip_prefix("--max-pids=") {
            match parse_u64_option(value) {
                Ok(value) => limits.max_pids = value,
                Err(error) => {
                    eprintln!("orditela-winbox: {error}");
                    return ExitCode::from(64);
                }
            }
        } else if let Some(value) = arg.strip_prefix("--preserve-active-process=") {
            no_children = value == "1";
        } else {
            eprintln!("orditela-winbox: unknown job-control argument {arg}");
            return ExitCode::from(64);
        }
    }
    let result = open_job(owner).and_then(|job| {
        let applied = apply_job_control(job, limits, no_children);
        unsafe { CloseHandle(job) };
        applied
    });
    if result.is_ok() {
        println!("job_control=ok");
        ExitCode::SUCCESS
    } else {
        eprintln!("orditela-winbox: job-control update failed");
        ExitCode::from(70)
    }
}

fn host_memory() -> ExitCode {
    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: status is writable storage of the documented MEMORYSTATUSEX
    // size and its length field has been initialized before the call.
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
        return ExitCode::from(70);
    }
    let pressure = if status.memory_load >= 95 {
        "critical"
    } else if status.memory_load >= 85 {
        "elevated"
    } else {
        "normal"
    };
    println!("physical_total_bytes={}", status.total_phys);
    println!(
        "swap_used_bytes={}",
        status
            .total_page_file
            .saturating_sub(status.avail_page_file)
    );
    println!("pressure={pressure}");
    ExitCode::SUCCESS
}

fn job_terminate(args: &[String]) -> ExitCode {
    let Some(owner) = args.get(1).and_then(|pid| pid.parse::<u32>().ok()) else {
        eprintln!("orditela-winbox: --job-terminate takes an owner pid");
        return ExitCode::from(64);
    };
    let outcome = open_job_with_access(owner, JOB_OBJECT_TERMINATE).map(|job| {
        // SAFETY: job is a live handle owned by this scope; exit code 75 is
        // the deterministic resource-governance receipt code.
        let result = unsafe { TerminateJobObject(job, 75) };
        unsafe { CloseHandle(job) };
        result
    });
    match outcome {
        Ok(result) if result != 0 => ExitCode::SUCCESS,
        _ => {
            eprintln!("orditela-winbox: job terminate failed");
            ExitCode::from(70)
        }
    }
}

fn job_query(args: &[String]) -> ExitCode {
    let Some(owner) = args.get(1).and_then(|pid| pid.parse::<u32>().ok()) else {
        eprintln!("orditela-winbox: --job-query takes an owner pid");
        return ExitCode::from(64);
    };
    let outcome = open_job(owner).and_then(|job| {
        let memory = query_memory_usage(job);
        let limits = query_extended_limits(job);
        unsafe { CloseHandle(job) };
        memory.and_then(|memory| limits.map(|limits| (memory, limits)))
    });
    match outcome {
        Ok((memory, limits)) => {
            println!("job_memory_current_bytes={}", memory.job_memory);
            println!("job_memory_peak_bytes={}", memory.peak_job_memory_used);
            println!("job_memory_limit_bytes={}", limits.job_memory_limit);
            ExitCode::SUCCESS
        }
        Err(()) => {
            eprintln!("orditela-winbox: job query failed");
            ExitCode::from(70)
        }
    }
}

struct Spawned {
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
}

/// One quoted Win32 command-line token, or `None` when the text cannot
/// be represented without escaping — the confiner refuses rather than
/// mis-quote a security boundary.
fn quoted(text: &OsStr) -> Option<Vec<u16>> {
    if text.to_string_lossy().contains('"') {
        return None;
    }
    let mut token = Vec::with_capacity(2 + text.len());
    token.push(u16::from(b'"'));
    token.extend_from_slice(&wide_unterminated(text));
    token.push(u16::from(b'"'));
    Some(token)
}

/// Spawn `program args` suspended — AppContainer-confined when `sid`
/// is set — inheriting this process's standard handles. The caller
/// assigns the job, resumes and waits.
fn spawn_suspended(
    program: &OsStr,
    args: &[String],
    sid: Option<*mut core::ffi::c_void>,
) -> Result<Spawned, ()> {
    let application = wide(program);
    let mut command_line = quoted(program).ok_or(())?;
    for arg in args {
        command_line.push(u16::from(b' '));
        command_line.extend_from_slice(&quoted(OsStr::new(arg)).ok_or(())?);
    }
    command_line.push(0);

    // The attribute list storage must outlive CreateProcessW.
    let mut attribute_buffer: Vec<u8> = Vec::new();
    let capabilities = SecurityCapabilities {
        app_container_sid: sid.unwrap_or(std::ptr::null_mut()),
        capabilities: std::ptr::null_mut(),
        capability_count: 0,
        reserved: 0,
    };
    if sid.is_some() {
        let mut size = 0usize;
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(());
        }
        attribute_buffer = vec![0u8; size];
        let attribute_list = attribute_buffer.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(attribute_list, 1, 0, &mut size) } == 0 {
            return Err(());
        }
        if unsafe {
            UpdateProcThreadAttribute(
                attribute_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                &capabilities as *const SecurityCapabilities as *const core::ffi::c_void,
                std::mem::size_of::<SecurityCapabilities>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            unsafe { DeleteProcThreadAttributeList(attribute_list) };
            return Err(());
        }
    }

    let extended = sid.is_some();
    let mut startup = StartupInfoExW {
        startup: StartupInfoW {
            cb: if extended {
                std::mem::size_of::<StartupInfoExW>() as u32
            } else {
                std::mem::size_of::<StartupInfoW>() as u32
            },
            reserved: std::ptr::null_mut(),
            desktop: std::ptr::null_mut(),
            title: std::ptr::null_mut(),
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: STARTF_USESTDHANDLES,
            show_window: 0,
            cb_reserved2: 0,
            reserved2: std::ptr::null_mut(),
            std_input: unsafe { GetStdHandle(STD_INPUT_HANDLE) },
            std_output: unsafe { GetStdHandle(STD_OUTPUT_HANDLE) },
            std_error: unsafe { GetStdHandle(STD_ERROR_HANDLE) },
        },
        attribute_list: if extended {
            attribute_buffer.as_mut_ptr().cast()
        } else {
            std::ptr::null_mut()
        },
    };
    let mut information = ProcessInformation {
        process: std::ptr::null_mut(),
        thread: std::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // inherit handles: the child's stdio is the confiner's
            CREATE_SUSPENDED
                | if extended {
                    EXTENDED_STARTUPINFO_PRESENT
                } else {
                    0
                },
            std::ptr::null(), // inherit the (already scrubbed) env
            std::ptr::null(),
            &mut startup.startup,
            &mut information,
        )
    };
    if extended {
        unsafe { DeleteProcThreadAttributeList(attribute_buffer.as_mut_ptr().cast()) };
    }
    if created == 0 || information.process.is_null() {
        return Err(());
    }
    Ok(Spawned {
        process: information.process,
        thread: information.thread,
    })
}

/// One full confined placement: job → AppContainer SID → root grant →
/// suspended spawn → job assign → resume → wait → exit code. Any step
/// that cannot be proven fails before the child resumes — never a
/// degraded spawn.
fn run_confined(
    no_children: bool,
    root: Option<&Path>,
    appcontainer: bool,
    program: &OsStr,
    args: &[String],
) -> Result<u32, ()> {
    run_confined_with_resources(
        no_children,
        root,
        appcontainer,
        program,
        args,
        ResourceLimits::NONE,
        std::process::id(),
    )
}

fn run_confined_with_resources(
    no_children: bool,
    root: Option<&Path>,
    appcontainer: bool,
    program: &OsStr,
    args: &[String],
    resources: ResourceLimits,
    owner_pid: u32,
) -> Result<u32, ()> {
    let job = create_job(no_children, resources, owner_pid)?;
    let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
    let result = (|| {
        if appcontainer {
            sid = derive_sid(&container_name(root))?;
            if let Some(root) = root {
                grant_root(root, sid)?;
            }
        }
        let spawned = spawn_suspended(program, args, appcontainer.then_some(sid))?;
        let outcome = (|| {
            if unsafe { AssignProcessToJobObject(job, spawned.process) } == 0 {
                unsafe { TerminateProcess(spawned.process, 70) };
                return Err(());
            }
            if unsafe { ResumeThread(spawned.thread) } == u32::MAX {
                unsafe { TerminateProcess(spawned.process, 70) };
                return Err(());
            }
            unsafe { WaitForSingleObject(spawned.process, INFINITE) };
            let mut code = 70;
            unsafe { GetExitCodeProcess(spawned.process, &mut code) };
            Ok(code)
        })();
        unsafe {
            CloseHandle(spawned.thread);
            CloseHandle(spawned.process);
        }
        outcome
    })();
    if !sid.is_null() {
        unsafe { FreeSid(sid) };
    }
    // Closing the job handle enforces KILL_ON_JOB_CLOSE on every
    // descendant still inside it.
    unsafe { CloseHandle(job) };
    result
}

// ---------- probe targets: report facts about the confined context ----------

fn self_exe() -> OsString {
    std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("orditela-winbox.exe"))
        .into_os_string()
}

/// Exit 0 when `path` is writable from this context.
fn try_write(path: &Path) -> ExitCode {
    match std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(path);
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(1),
    }
}

/// Exit 0 when this context can spawn a child of its own.
fn try_spawn() -> ExitCode {
    match std::process::Command::new(self_exe()).arg("--nop").spawn() {
        Ok(mut child) => {
            let _ = child.wait();
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(1),
    }
}

/// Exit 0 when `name` is present in this context's environment.
fn try_env(name: &str) -> ExitCode {
    if std::env::var_os(name).is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Exit 0 when this context can reach a same-host TCP listener.
fn try_connect(port: u16) -> ExitCode {
    match std::net::TcpStream::connect(("127.0.0.1", port)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

fn report(name: &str, verdict: bool) -> bool {
    if verdict {
        println!("{name}=ok");
    } else {
        println!("{name}=fail");
    }
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    verdict
}

fn probe_job_memory() -> bool {
    let limits = ResourceLimits {
        memory_soft_cap_bytes: Some(32 * 1024 * 1024),
        memory_hard_cap_bytes: Some(64 * 1024 * 1024),
        max_pids: Some(8),
        ..ResourceLimits::NONE
    };
    let Ok(job) = create_job(false, limits, std::process::id()) else {
        return false;
    };
    let dynamic = ResourceLimits {
        memory_soft_cap_bytes: Some(48 * 1024 * 1024),
        memory_hard_cap_bytes: Some(96 * 1024 * 1024),
        max_pids: Some(6),
        ..ResourceLimits::NONE
    };
    let dynamic_verdict = open_job(std::process::id()).and_then(|opened| {
        let result = apply_job_control(opened, dynamic, false).and_then(|()| {
            query_memory_usage(opened).and_then(|_memory| {
                query_extended_limits(opened).map(|limits| {
                    limits.job_memory_limit == 48 * 1024 * 1024
                        && limits.basic.limit_flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0
                        && limits.basic.active_process_limit == 6
                })
            })
        });
        unsafe { CloseHandle(opened) };
        result
    });
    let verdict = dynamic_verdict.unwrap_or(false);
    unsafe { CloseHandle(job) };
    verdict
}

/// Exercise every confinement primitive for real and print one
/// `<name>=ok|fail` line each. The probe confines copies of this same
/// binary under the exact machinery a placement uses, so a stage's
/// success is enforcement proof, not configuration.
fn probe() -> ExitCode {
    let exe = self_exe();

    // The job machinery itself: create, limit, assign, resume, wait.
    let job = report(
        "job",
        run_confined(true, None, false, &exe, &["--nop".to_owned()])
            .map(|code| code == 0)
            .unwrap_or(false),
    );

    let job_memory = report("job_memory", probe_job_memory());

    // An AppContainer token is created and the child comes up under it.
    let appcontainer = report(
        "appcontainer",
        run_confined(false, None, true, &exe, &["--nop".to_owned()])
            .map(|code| code == 0)
            .unwrap_or(false),
    );

    // Filesystem scope: writes outside the granted root are denied,
    // and the DACL grant really opens the domain root.
    let probe_dir = std::env::temp_dir().join(format!("orditela-winbox-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&probe_dir);
    let denied = run_confined(
        false,
        None,
        true,
        &exe,
        &[
            "--try-write".to_owned(),
            probe_dir.join("denied.tmp").to_string_lossy().into_owned(),
        ],
    )
    .map(|code| code != 0)
    .unwrap_or(false);
    let granted_dir = probe_dir.join("root");
    let _ = std::fs::create_dir_all(&granted_dir);
    let granted = run_confined(
        false,
        Some(&granted_dir),
        true,
        &exe,
        &[
            "--try-write".to_owned(),
            granted_dir
                .join("granted.tmp")
                .to_string_lossy()
                .into_owned(),
        ],
    )
    .map(|code| code == 0)
    .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&probe_dir);
    let fs = report("fs", denied && granted);

    // Network denial: a capability-less AppContainer child cannot
    // reach even a loopback listener it shares a host with.
    let net = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => {
            let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
            let verdict = run_confined(
                false,
                None,
                true,
                &exe,
                &["--try-connect".to_owned(), port.to_string()],
            )
            .map(|code| code != 0)
            .unwrap_or(false);
            report("net", verdict)
        }
        Err(_) => report("net", false),
    };

    // Child-process denial: inside the ACTIVE_PROCESS=1 job the
    // confined process cannot spawn.
    let children = report(
        "children",
        run_confined(true, None, true, &exe, &["--try-spawn".to_owned()])
            .map(|code| code != 0)
            .unwrap_or(false),
    );
    let _ = (job, job_memory, appcontainer, fs, net, children);
    ExitCode::SUCCESS
}

// ---------- the placement CLI ----------

struct Placement {
    fs: bool,
    net: bool,
    child: bool,
    resources: ResourceLimits,
    owner_pid: Option<u32>,
    writable_root: Option<PathBuf>,
    program: OsString,
    args: Vec<String>,
}

fn parse(args: &[String]) -> Result<Placement, String> {
    let mut placement = Placement {
        fs: false,
        net: false,
        child: false,
        resources: ResourceLimits::NONE,
        owner_pid: None,
        writable_root: None,
        program: OsString::new(),
        args: Vec::new(),
    };
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            placement.program =
                OsStr::new(args.get(index + 1).ok_or("program required after --")?).to_os_string();
            placement.args = args[index + 2..].to_vec();
            return Ok(placement);
        } else if let Some(spec) = arg.strip_prefix("--isolation=") {
            let flags: Vec<char> = spec.chars().collect();
            let [fs, net, child, _scrub] = flags.as_slice() else {
                return Err("--isolation takes four flag characters".to_owned());
            };
            placement.fs = *fs == '1';
            placement.net = *net == '1';
            placement.child = *child == '1';
        } else if let Some(value) = arg.strip_prefix("--memory-soft=") {
            placement.resources.memory_soft_cap_bytes = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--memory-hard=") {
            placement.resources.memory_hard_cap_bytes = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--max-pids=") {
            placement.resources.max_pids = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--job-owner-pid=") {
            let owner = value
                .parse::<u32>()
                .map_err(|_| format!("invalid job owner pid {value}"))?;
            if owner == 0 {
                return Err("job owner pid must be nonzero".to_owned());
            }
            placement.owner_pid = Some(owner);
        } else if arg == "--root" {
            let root = args.get(index + 1).ok_or("--root takes a path")?;
            placement.writable_root = Some(Path::new(root).to_path_buf());
            index += 1;
        } else {
            return Err(format!("unknown argument {arg}"));
        }
        index += 1;
    }
    Err("program required after --".to_owned())
}

/// Apply the declared confinement then run the target to completion.
/// Every step that cannot be proven exits before resume — a placement
/// never degrades into an unconfined child.
fn confine(placement: &Placement) -> ExitCode {
    if placement.resources.validate().is_err()
        || placement.resources.memory_low_bytes.is_some()
        || placement.resources.swap_max_bytes.is_some()
    {
        eprintln!("orditela-winbox: invalid or unenforceable resource declaration");
        return ExitCode::from(64);
    }
    let appcontainer = placement.fs || placement.net;
    match run_confined_with_resources(
        placement.child,
        placement.writable_root.as_deref(),
        appcontainer,
        &placement.program,
        &placement.args,
        placement.resources,
        placement.owner_pid.unwrap_or_else(std::process::id),
    ) {
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(()) => {
            eprintln!("orditela-winbox: confinement failed before resume");
            ExitCode::from(70)
        }
    }
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--probe") => probe(),
        Some("--job-control") => job_control(&args),
        Some("--job-query") => job_query(&args),
        Some("--job-terminate") => job_terminate(&args),
        Some("--host-memory") => host_memory(),
        Some("--nop") => ExitCode::SUCCESS,
        Some("--spawn-sleeper") => {
            match std::process::Command::new(self_exe())
                .args(["--sleep-ms", "60000"])
                .spawn()
            {
                Ok(mut child) => {
                    println!("child_pid={}", child.id());
                    use std::io::Write as _;
                    let _ = std::io::stdout().flush();
                    std::thread::sleep(std::time::Duration::from_millis(60_000));
                    let _ = child.kill();
                    let _ = child.wait();
                    ExitCode::SUCCESS
                }
                Err(_) => ExitCode::from(70),
            }
        }
        Some("--sleep-ms") => args
            .get(1)
            .and_then(|milliseconds| milliseconds.parse::<u64>().ok())
            .map(|milliseconds| {
                std::thread::sleep(std::time::Duration::from_millis(milliseconds));
                ExitCode::SUCCESS
            })
            .unwrap_or_else(|| ExitCode::from(64)),
        Some("--try-write") => args
            .get(1)
            .map(|path| try_write(Path::new(path)))
            .unwrap_or_else(|| ExitCode::from(64)),
        Some("--try-spawn") => try_spawn(),
        Some("--try-env") => args
            .get(1)
            .map(|name| try_env(name))
            .unwrap_or_else(|| ExitCode::from(64)),
        Some("--try-connect") => args
            .get(1)
            .and_then(|port| port.parse::<u16>().ok())
            .map(try_connect)
            .unwrap_or_else(|| ExitCode::from(64)),
        _ => match parse(&args) {
            Ok(placement) => confine(&placement),
            Err(error) => {
                eprintln!("orditela-winbox: {error}");
                ExitCode::from(64)
            }
        },
    }
}
