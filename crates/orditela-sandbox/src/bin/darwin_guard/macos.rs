//! Raw Darwin enforcement for the process-tree memory guard. All `unsafe`
//! is confined to this helper module; `orditela-sandbox` library code remains
//! `unsafe`-free.
#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use orditela_sandbox::{
    HostMemoryPressure, HostMemoryStatus, ResourceBudgetExceeded, ResourceBudgetReason,
    ResourceEvent, ResourceLimits, ResourceThrottle, TreeMemoryMeasurement, darwin_action_path,
    darwin_control_path, darwin_status_path, encode_host_memory_status, encode_resource_event,
    encode_tree_memory_measurement,
};

const EXIT_BUDGET_EXCEEDED: u8 = 75;
const STOP_PHASE: Duration = Duration::from_millis(120);
const RUN_PHASE: Duration = Duration::from_millis(80);
const TERM_GRACE: Duration = Duration::from_millis(400);
const RUN_DUTY_MILLI: u32 = 400;
const PROC_FLAG_INEXIT: u32 = 4;

struct Config {
    limits: ResourceLimits,
    sample: Duration,
    control_dir: PathBuf,
    program: std::ffi::OsString,
    args: Vec<String>,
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

fn parse(args: &[String]) -> Result<Config, String> {
    let mut limits = ResourceLimits::NONE;
    let mut sample = Duration::from_millis(50);
    let mut control_dir = std::env::temp_dir();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            let program = args
                .get(index + 1)
                .ok_or("program required after --")?
                .clone();
            return Ok(Config {
                limits,
                sample,
                control_dir,
                program: OsStr::new(&program).to_os_string(),
                args: args[index + 2..].to_vec(),
            });
        }
        if arg == "--control-dir" {
            index += 1;
            control_dir = PathBuf::from(args.get(index).ok_or("missing control directory")?);
        } else if let Some(value) = arg.strip_prefix("--memory-low=") {
            limits.memory_low_bytes = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--memory-soft=") {
            limits.memory_soft_cap_bytes = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--memory-hard=") {
            limits.memory_hard_cap_bytes = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--max-pids=") {
            limits.max_pids = parse_u64_option(value)?;
        } else if let Some(value) = arg.strip_prefix("--sample-ms=") {
            sample = Duration::from_millis(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid sample interval {value}"))?
                    .max(10),
            );
        } else if arg.starts_with("--swap-max=") {
            return Err("Darwin cannot enforce a per-process swap cap".to_owned());
        } else {
            return Err(format!("unknown argument {arg}"));
        }
        index += 1;
    }
    Err("program required after --".to_owned())
}

fn report(name: &str, verdict: bool) {
    println!("{name}={}", if verdict { "ok" } else { "fail" });
    let _ = std::io::stdout().flush();
}

fn probe() -> ExitCode {
    let pid = unsafe { libc::getpid() };
    report("rusage", phys_footprint(pid).is_some());
    report(
        "process_tree",
        list_child_pids(pid).is_some() && list_group_pids(pid).is_some(),
    );
    let host = host_memory();
    report(
        "host_memory",
        host.memorystatus_level.is_some() && host.swap_used_bytes.is_some(),
    );
    ExitCode::SUCCESS
}

fn phys_footprint(pid: libc::pid_t) -> Option<u64> {
    let mut usage = MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: `usage` points at writable storage with the exact layout
    // requested by RUSAGE_INFO_V4. Despite libc's pointer-to-pointer type,
    // Darwin writes the structure directly into this buffer.
    let result =
        unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, usage.as_mut_ptr().cast()) };
    if result != 0 {
        return None;
    }
    // SAFETY: success means the kernel initialized the complete V4 record.
    let usage = unsafe { usage.assume_init() };
    Some(usage.ri_phys_footprint)
}

fn list_child_pids(pid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    list_pids(pid, false)
}

fn list_group_pids(pgid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    list_pids(pgid, true)
}

fn list_pids(subject: libc::pid_t, group: bool) -> Option<Vec<libc::pid_t>> {
    let mut capacity = 16usize;
    loop {
        let mut pids = vec![0 as libc::pid_t; capacity];
        let bytes = capacity.checked_mul(std::mem::size_of::<libc::pid_t>())?;
        let bytes = i32::try_from(bytes).ok()?;
        // SAFETY: `pids` is a valid writable pid_t buffer of `bytes` bytes.
        // Darwin's listchild/listpgrp wrappers return a pid count, not bytes.
        let count = unsafe {
            if group {
                libc::proc_listpgrppids(subject, pids.as_mut_ptr().cast(), bytes)
            } else {
                libc::proc_listchildpids(subject, pids.as_mut_ptr().cast(), bytes)
            }
        };
        if count < 0 {
            return None;
        }
        if count == 0 {
            return Some(Vec::new());
        }
        if count as usize == capacity {
            capacity = capacity.checked_mul(2)?;
            continue;
        }
        pids.truncate(count as usize);
        pids.retain(|pid| *pid > 0);
        return Some(pids);
    }
}

#[derive(Clone, Copy, Default)]
struct HostMemory {
    physical_total_bytes: Option<u64>,
    memorystatus_level: Option<u32>,
    pressure_level: Option<u32>,
    swap_used_bytes: Option<u64>,
}

impl HostMemory {
    fn pressure(self) -> HostMemoryPressure {
        if self.pressure_level.is_some_and(|level| level >= 4)
            || self.memorystatus_level.is_some_and(|level| level <= 5)
        {
            HostMemoryPressure::Critical
        } else if self.pressure_level.is_some_and(|level| level >= 2)
            || self.memorystatus_level.is_some_and(|level| level <= 20)
        {
            HostMemoryPressure::Elevated
        } else {
            HostMemoryPressure::Normal
        }
    }
}

fn sysctl_u32(name: &std::ffi::CStr) -> Option<u32> {
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>();
    // SAFETY: value/size describe writable storage of the correct sysctl type.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut value as *mut u32).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then_some(value)
}

fn sysctl_u64(name: &std::ffi::CStr) -> Option<u64> {
    let mut value = 0u64;
    let mut size = std::mem::size_of::<u64>();
    // SAFETY: value/size describe writable storage of the correct sysctl type.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut value as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then_some(value)
}

fn swap_used() -> Option<u64> {
    let mut usage = MaybeUninit::<libc::xsw_usage>::zeroed();
    let mut size = std::mem::size_of::<libc::xsw_usage>();
    // SAFETY: usage/size describe writable storage for vm.swapusage's
    // documented xsw_usage structure.
    let result = unsafe {
        libc::sysctlbyname(
            c"vm.swapusage".as_ptr(),
            usage.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return None;
    }
    // SAFETY: successful sysctl initialization is complete for xsw_usage.
    let usage = unsafe { usage.assume_init() };
    Some(usage.xsu_used)
}

fn host_memory() -> HostMemory {
    HostMemory {
        physical_total_bytes: sysctl_u64(c"hw.memsize"),
        memorystatus_level: sysctl_u32(c"kern.memorystatus_level"),
        pressure_level: sysctl_u32(c"kern.memorystatus_vm_pressure_level"),
        swap_used_bytes: swap_used(),
    }
}

fn host_memory_query() -> ExitCode {
    let host = host_memory();
    let (Some(physical_total_bytes), Some(swap_used_bytes)) =
        (host.physical_total_bytes, host.swap_used_bytes)
    else {
        return ExitCode::from(70);
    };
    print!(
        "{}",
        encode_host_memory_status(HostMemoryStatus {
            physical_total_bytes,
            swap_used_bytes,
            pressure: host.pressure(),
        })
    );
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

fn is_zombie_or_exiting(pid: libc::pid_t) -> bool {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: info points at writable proc_bsdinfo storage of `size` bytes.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            1,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read != size {
        return false;
    }
    // SAFETY: a full successful read initialized the record.
    let info = unsafe { info.assume_init() };
    info.pbi_status == libc::SZOMB || info.pbi_flags & PROC_FLAG_INEXIT != 0
}

fn process_running(pid: libc::pid_t) -> bool {
    // SAFETY: signal zero probes existence without delivering a signal.
    let exists = unsafe { libc::kill(pid, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    exists && !is_zombie_or_exiting(pid)
}

#[derive(Default)]
struct TreeCache {
    known: BTreeSet<libc::pid_t>,
}

impl TreeCache {
    fn scan(&mut self, root: libc::pid_t) -> Vec<libc::pid_t> {
        self.known.insert(root);
        let mut ordered = Vec::new();
        let mut visited = BTreeSet::new();
        let mut pending: Vec<_> = self.known.iter().copied().collect();
        if !pending.contains(&root) {
            pending.push(root);
        }
        // Depth-first parent-before-child traversal. Seeding with every known
        // descendant preserves lineage even when an intermediate process exits
        // and its children are reparented before the next sample.
        while let Some(pid) = pending.pop() {
            if !visited.insert(pid) {
                continue;
            }
            ordered.push(pid);
            if let Some(children) = list_child_pids(pid) {
                for child in children.iter().copied().rev() {
                    self.known.insert(child);
                    pending.push(child);
                }
            }
        }
        // The dedicated process group is a second lineage witness for members
        // that did not escape it; recursive parentage above covers those that did.
        if let Some(group) = list_group_pids(root) {
            for pid in group {
                self.known.insert(pid);
                if !ordered.contains(&pid) {
                    ordered.push(pid);
                }
            }
        }
        let live: BTreeSet<_> = ordered
            .iter()
            .copied()
            .filter(|pid| process_running(*pid) || *pid == root)
            .collect();
        self.known.retain(|pid| live.contains(pid));
        ordered.retain(|pid| live.contains(pid));
        ordered
    }
}

fn signal_pid(pid: libc::pid_t, signal: libc::c_int) {
    // SAFETY: pid was observed as a member of this workload's lineage or its
    // dedicated process group; signal delivery errors are intentionally
    // ignored because processes may exit concurrently with enforcement.
    unsafe {
        libc::kill(pid, signal);
    }
}

fn signal_tree(pids: &[libc::pid_t], root: libc::pid_t, signal: libc::c_int) {
    if signal == libc::SIGTERM || signal == libc::SIGKILL {
        // The group signal is atomic for members that remained in the group;
        // per-pid signals below cover descendants that escaped the group.
        // SAFETY: the negative pid addresses only the workload's dedicated
        // process group created by the guard at spawn.
        unsafe {
            libc::kill(-root, signal);
        }
    }
    let ordered: Box<dyn Iterator<Item = &libc::pid_t> + '_> = if signal == libc::SIGCONT {
        Box::new(pids.iter().rev())
    } else {
        Box::new(pids.iter())
    };
    for pid in ordered {
        signal_pid(*pid, signal);
    }
}

#[derive(Clone, Copy)]
struct Sample {
    resident_bytes: u64,
    process_count: u64,
}

fn measure(pids: &[libc::pid_t]) -> Sample {
    let resident_bytes = pids
        .iter()
        .filter_map(|pid| phys_footprint(*pid))
        .fold(0u64, u64::saturating_add);
    Sample {
        resident_bytes,
        process_count: pids.len() as u64,
    }
}

fn emit(event: ResourceEvent) {
    eprintln!("{}", encode_resource_event(event));
    let _ = std::io::stderr().flush();
}

fn sweep_tree(root: libc::pid_t, cache: &mut TreeCache, graceful: bool) {
    let mut all_pids = BTreeSet::new();
    let mut pids = cache.scan(root);
    all_pids.extend(pids.iter().copied());
    // Freeze parents before descendants so no member can fork a replacement
    // while the termination scan is in flight.
    signal_tree(&pids, root, libc::SIGSTOP);
    if graceful {
        signal_tree(&pids, root, libc::SIGTERM);
        signal_tree(&pids, root, libc::SIGCONT);

        let deadline = Instant::now() + TERM_GRACE;
        while Instant::now() < deadline {
            pids = cache.scan(root);
            all_pids.extend(pids.iter().copied());
            if !pids.iter().any(|pid| process_running(*pid)) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    // Never predicate SIGKILL on a successful re-scan: process enumeration is
    // allowed to race reparenting and zombie teardown, while the dedicated
    // process group remains an atomic kernel witness. The accumulated
    // per-pid list covers descendants that escaped that group.
    pids = cache.scan(root);
    all_pids.extend(pids.iter().copied());
    let kill_list: Vec<_> = all_pids.iter().copied().collect();
    signal_tree(&kill_list, root, libc::SIGSTOP);
    signal_tree(&kill_list, root, libc::SIGKILL);

    // SIGKILL is not maskable. Repeat the group plus escaped-descendant
    // signals until no scanned member remains running; zombie members are not
    // orphaned work and are reaped by their new parent.
    loop {
        pids = cache.scan(root);
        all_pids.extend(pids.iter().copied());
        if !pids.iter().any(|pid| process_running(*pid)) {
            break;
        }
        let kill_list: Vec<_> = all_pids.iter().copied().collect();
        signal_tree(&kill_list, root, libc::SIGKILL);
        thread::sleep(Duration::from_millis(20));
    }
}

fn terminate_tree(root: libc::pid_t, cache: &mut TreeCache, child: &mut Child) {
    sweep_tree(root, cache, true);
    let _ = child.wait();
}

fn kill_tree(root: libc::pid_t, cache: &mut TreeCache) {
    sweep_tree(root, cache, false);
}

struct ThrottleState {
    active: bool,
    stopped: bool,
    phase_started: Instant,
}

impl ThrottleState {
    fn new() -> Self {
        Self {
            active: false,
            stopped: false,
            phase_started: Instant::now(),
        }
    }

    fn maintain(&mut self, pids: &[libc::pid_t], root: libc::pid_t, active: bool) {
        if !active {
            if self.active {
                signal_tree(pids, root, libc::SIGCONT);
            }
            self.active = false;
            self.stopped = false;
            return;
        }
        if !self.active {
            self.active = true;
            self.stopped = true;
            self.phase_started = Instant::now();
            signal_tree(pids, root, libc::SIGSTOP);
            return;
        }
        let elapsed = self.phase_started.elapsed();
        if self.stopped && elapsed >= STOP_PHASE {
            signal_tree(pids, root, libc::SIGCONT);
            self.stopped = false;
            self.phase_started = Instant::now();
        } else if !self.stopped && elapsed >= RUN_PHASE {
            signal_tree(pids, root, libc::SIGSTOP);
            self.stopped = true;
            self.phase_started = Instant::now();
        }
    }
}

fn spawn_workload(config: &Config) -> Result<Child, std::io::Error> {
    let mut command = Command::new(&config.program);
    command
        .args(&config.args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // SAFETY: the pre-exec closure only calls async-signal-safe setpgid and
    // reports its error; the child becomes leader of its own process group
    // before any workload code executes.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    command.spawn()
}

fn spawn_watchdog() -> Result<Child, std::io::Error> {
    let exe = std::env::current_exe()?;
    let mut command = Command::new(exe);
    command
        .arg("--watchdog")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the pre-exec closure only calls async-signal-safe setpgid and
    // reports its error; separation keeps host process-group signals from
    // disabling the lifecycle witness before it can reap the workload.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    command.spawn()
}

fn reap_watchdog(watchdog: &mut Child) {
    let _ = watchdog.kill();
    let _ = watchdog.wait();
}

fn watchdog() -> ExitCode {
    let mut registration = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match std::io::stdin().read(&mut byte) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => registration.push(byte[0]),
            Err(_) => return ExitCode::from(70),
        }
    }
    let Ok(registration) = String::from_utf8(registration) else {
        return ExitCode::from(64);
    };
    let Some(root) = registration.parse::<libc::pid_t>().ok() else {
        return ExitCode::from(64);
    };
    let (eof_sender, eof) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut byte = [0u8; 1];
        loop {
            match std::io::stdin().read(&mut byte) {
                Ok(0) => {
                    let _ = eof_sender.send(true);
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    let _ = eof_sender.send(false);
                    break;
                }
            }
        }
    });
    let mut cache = TreeCache::default();
    let clean_eof = loop {
        cache.scan(root);
        match eof.try_recv() {
            Ok(clean) => break clean,
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break false,
        }
        thread::sleep(Duration::from_millis(25));
    };
    kill_tree(root, &mut cache);
    if clean_eof {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(70)
    }
}

/// Autonomous guard eviction is limited to evidence anchored in this tree's
/// own enforcement contract. Host-critical pressure is intentionally absent:
/// it is shared host state, so only the governor's weighted victim selection
/// may decide which tree is evicted for it.
fn autonomous_eviction_reason(
    sample: Sample,
    limits: ResourceLimits,
) -> Option<ResourceBudgetReason> {
    if limits
        .memory_hard_cap_bytes
        .is_some_and(|cap| sample.resident_bytes > cap)
    {
        Some(ResourceBudgetReason::HardCapExceeded)
    } else if limits
        .max_pids
        .is_some_and(|cap| sample.process_count > cap)
    {
        Some(ResourceBudgetReason::PidLimitExceeded)
    } else {
        None
    }
}

fn write_tree_status(
    path: &Path,
    sample: Sample,
    limits: ResourceLimits,
    exceeded: Option<ResourceBudgetReason>,
) {
    let temporary = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let measurement = TreeMemoryMeasurement {
        resident_bytes: sample.resident_bytes,
        process_count: sample.process_count,
        effective_soft_cap_bytes: limits.memory_soft_cap_bytes,
        effective_hard_cap_bytes: limits.memory_hard_cap_bytes,
        exceeded,
    };
    if std::fs::write(&temporary, encode_tree_memory_measurement(measurement)).is_ok() {
        let _ = std::fs::rename(&temporary, path);
    }
}

fn apply_tree_action(
    path: &Path,
    pids: &[libc::pid_t],
    root: libc::pid_t,
    held: &mut bool,
) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let _ = std::fs::remove_file(path);
    match text.trim() {
        "resume" => {
            *held = false;
            signal_tree(pids, root, libc::SIGCONT);
        }
        "yield" => {
            *held = true;
            signal_tree(pids, root, libc::SIGSTOP);
        }
        "evict" => return true,
        _ => eprintln!("orditela-darwin-guard: ignored malformed pressure action"),
    }
    false
}

fn apply_control_update(limits: &mut ResourceLimits, path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    match ResourceLimits::parse_control_record(&text) {
        Ok(update) => {
            // Darwin has no per-process swap limit surface. A record carrying
            // one is never generated by the library, and ignoring it here is
            // safer than pretending it was enforced.
            if update.swap_max_bytes.is_none() {
                *limits = update;
            }
        }
        Err(error) => eprintln!("orditela-darwin-guard: ignored malformed control update: {error}"),
    }
}

fn guard(config: Config) -> ExitCode {
    if config.limits.validate().is_err()
        || config.limits.memory_low_bytes.is_some()
        || config.limits.swap_max_bytes.is_some()
    {
        eprintln!("orditela-darwin-guard: invalid or unenforceable resource declaration");
        return ExitCode::from(64);
    }
    if !config.limits.requires_enforcement() {
        eprintln!("orditela-darwin-guard: no resource dimensions declared");
        return ExitCode::from(64);
    }
    // SAFETY: getpid has no failure mode and no memory-safety precondition.
    let guard_pid = unsafe { libc::getpid() } as u32;
    let endpoint = |path: PathBuf| {
        config
            .control_dir
            .join(path.file_name().expect("guard file name"))
    };
    let control = endpoint(darwin_control_path(guard_pid));
    let status = endpoint(darwin_status_path(guard_pid));
    let action = endpoint(darwin_action_path(guard_pid));
    let mut cache = TreeCache::default();
    let mut watchdog = match spawn_watchdog() {
        Ok(watchdog) => watchdog,
        Err(error) => {
            eprintln!("orditela-darwin-guard: lifecycle watchdog failed to start: {error}");
            return ExitCode::from(70);
        }
    };
    let mut child = match spawn_workload(&config) {
        Ok(child) => child,
        Err(error) => {
            reap_watchdog(&mut watchdog);
            eprintln!("orditela-darwin-guard: spawn failed before confinement: {error}");
            return ExitCode::from(70);
        }
    };
    let root = child.id() as libc::pid_t;
    let registered = match watchdog.stdin.as_mut() {
        Some(stdin) => writeln!(stdin, "{root}")
            .and_then(|()| stdin.flush())
            .is_ok(),
        None => false,
    };
    if !registered {
        terminate_tree(root, &mut cache, &mut child);
        reap_watchdog(&mut watchdog);
        let _ = std::fs::remove_file(&control);
        let _ = std::fs::remove_file(&status);
        eprintln!("orditela-darwin-guard: lifecycle watchdog registration failed");
        return ExitCode::from(70);
    }
    let mut limits = config.limits;
    let mut throttle = ThrottleState::new();
    let mut throttle_announced_processes = 0u64;
    let mut externally_held = false;

    loop {
        apply_control_update(&mut limits, &control);
        match watchdog.try_wait() {
            Ok(Some(_)) | Err(_) => {
                terminate_tree(root, &mut cache, &mut child);
                reap_watchdog(&mut watchdog);
                let _ = std::fs::remove_file(&control);
                let _ = std::fs::remove_file(&status);
                eprintln!("orditela-darwin-guard: lifecycle watchdog exited before the guard");
                return ExitCode::from(70);
            }
            Ok(None) => {}
        }
        if let Ok(Some(exit_status)) = child.try_wait() {
            terminate_tree(root, &mut cache, &mut child);
            reap_watchdog(&mut watchdog);
            let _ = std::fs::remove_file(&control);
            let _ = std::fs::remove_file(&status);
            return ExitCode::from(exit_status.code().unwrap_or(1).min(255) as u8);
        }

        let pids = cache.scan(root);
        if apply_tree_action(&action, &pids, root, &mut externally_held) {
            terminate_tree(root, &mut cache, &mut child);
            reap_watchdog(&mut watchdog);
            let _ = std::fs::remove_file(&control);
            let _ = std::fs::remove_file(&status);
            let _ = std::fs::remove_file(&action);
            return ExitCode::from(EXIT_BUDGET_EXCEEDED);
        }
        let sample = measure(&pids);
        write_tree_status(&status, sample, limits, None);
        if let Some(reason) = autonomous_eviction_reason(sample, limits) {
            let exceeded = ResourceBudgetExceeded {
                resident_bytes: sample.resident_bytes,
                effective_soft_cap_bytes: limits.memory_soft_cap_bytes,
                effective_hard_cap_bytes: limits.memory_hard_cap_bytes,
                process_count: sample.process_count,
                reason,
            };
            write_tree_status(&status, sample, limits, Some(exceeded.reason));
            emit(ResourceEvent::Exceeded(exceeded));
            terminate_tree(root, &mut cache, &mut child);
            reap_watchdog(&mut watchdog);
            let _ = std::fs::remove_file(&control);
            // The terminal scalar measurement is the single-consumer
            // control-plane receipt. It intentionally outlives the guard so
            // the shell can observe the exact terminal resource truth without
            // scraping workload stdout/stderr; the consumer removes it.
            let _ = std::fs::remove_file(&action);
            return ExitCode::from(EXIT_BUDGET_EXCEEDED);
        }

        let soft_breach = limits
            .memory_soft_cap_bytes
            .is_some_and(|cap| sample.resident_bytes > cap);
        if soft_breach && sample.process_count > throttle_announced_processes {
            emit(ResourceEvent::Throttle(ResourceThrottle {
                resident_bytes: sample.resident_bytes,
                effective_soft_cap_bytes: limits.memory_soft_cap_bytes,
                effective_hard_cap_bytes: limits.memory_hard_cap_bytes,
                process_count: sample.process_count,
                duty_milli: RUN_DUTY_MILLI,
            }));
            throttle_announced_processes = sample.process_count;
        }
        if !soft_breach {
            throttle_announced_processes = 0;
        }
        if externally_held {
            signal_tree(&pids, root, libc::SIGSTOP);
        } else {
            throttle.maintain(&pids, root, soft_breach);
        }
        thread::sleep(config.sample);
    }
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--probe") {
        return probe();
    }
    if args.first().is_some_and(|arg| arg == "--watchdog") {
        return watchdog();
    }
    if args.first().is_some_and(|arg| arg == "--host-memory") {
        return host_memory_query();
    }
    match parse(&args) {
        Ok(config) => guard(config),
        Err(error) => {
            eprintln!("orditela-darwin-guard: {error}");
            ExitCode::from(64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_host_pressure_alone_is_not_an_autonomous_eviction_reason() {
        let host = HostMemory {
            memorystatus_level: Some(1),
            pressure_level: Some(4),
            ..HostMemory::default()
        };
        assert_eq!(host.pressure(), HostMemoryPressure::Critical);
        let sample = Sample {
            resident_bytes: 32,
            process_count: 1,
        };
        let limits = ResourceLimits {
            memory_soft_cap_bytes: Some(64),
            memory_hard_cap_bytes: Some(128),
            max_pids: Some(4),
            ..ResourceLimits::NONE
        };
        assert_eq!(autonomous_eviction_reason(sample, limits), None);
        assert_eq!(
            autonomous_eviction_reason(
                Sample {
                    resident_bytes: 129,
                    ..sample
                },
                limits
            ),
            Some(ResourceBudgetReason::HardCapExceeded)
        );
    }
}
