//! The Linux confiner: raw namespace, Landlock and seccomp-bpf
//! enforcement applied in one single-threaded process before an
//! in-place `execve`. All `unsafe` is confined to this module; the rest
//! of the workspace stays `unsafe`-free.
#![allow(unsafe_code)]

use std::ffi::{CString, OsStr};
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitCode};

use orditela_sandbox::{ResourceLimits, linux_cgroup_path, linux_cgroup_writes};

// `prctl`/seccomp selectors — stable ABI values the libc crate does not
// name on every target.
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

// asm-generic Landlock syscall numbers: identical on x86_64, aarch64
// and riscv64.
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Landlock ABI v1 filesystem access bits.
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const BASE_FS_ACCESS: u64 = (1 << 13) - 1;
/// A read-only grant: traverse, read and execute, never mutate.
const ACCESS_FS_READ: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;

// classic-BPF opcodes for the seccomp filter, pre-composed as
// BPF_LD+BPF_W+BPF_ABS, BPF_JMP+BPF_JEQ+BPF_K and BPF_RET+BPF_K.
const BPF_LD_ABS_W: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// `struct seccomp_data.nr` offset.
const SECCOMP_DATA_NR: u32 = 0;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

fn cpath(path: &Path) -> Result<CString, ()> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| ())
}

fn check(result: libc::c_int) -> Result<(), ()> {
    if result == 0 { Ok(()) } else { Err(()) }
}

fn write_proc(path: &str, body: &str) -> Result<(), ()> {
    std::fs::write(path, body).map_err(|_| ())
}

/// Enter a new user namespace and map the caller's effective uid/gid to
/// namespace root, granting the capabilities the later namespace and
/// Landlock steps need.
fn enter_userns() -> Result<(), ()> {
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
    write_proc("/proc/self/setgroups", "deny")?;
    write_proc("/proc/self/gid_map", &format!("0 {gid} 1"))?;
    write_proc("/proc/self/uid_map", &format!("0 {uid} 1"))?;
    Ok(())
}

/// Enter a mount namespace and detach mount propagation so nothing the
/// confined process mounts leaks back into the shared tree.
fn enter_mountns() -> Result<(), ()> {
    check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
    let root = c"/".as_ptr();
    check(unsafe {
        libc::mount(
            std::ptr::null(),
            root,
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    })
}

/// Enter a network namespace: loopback only, no ambient egress.
fn enter_netns() -> Result<(), ()> {
    check(unsafe { libc::unshare(libc::CLONE_NEWNET) })
}

fn landlock_ruleset(handled: u64) -> Result<libc::c_int, ()> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0,
        )
    };
    if fd < 0 {
        Err(())
    } else {
        Ok(fd as libc::c_int)
    }
}

fn landlock_abi() -> libc::c_long {
    unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

fn landlock_grant(ruleset: libc::c_int, path: &Path, access: u64) -> Result<(), ()> {
    let c_path = cpath(path)?;
    let parent = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if parent < 0 {
        return Err(());
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: parent,
    };
    let added = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const LandlockPathBeneathAttr,
            0,
        )
    };
    unsafe { libc::close(parent) };
    if added == 0 { Ok(()) } else { Err(()) }
}

fn landlock_restrict(ruleset: libc::c_int) -> Result<(), ()> {
    check(unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0) };
    unsafe { libc::close(ruleset) };
    if restricted == 0 { Ok(()) } else { Err(()) }
}

/// The deny-default filesystem scope: the whole tree is read-only
/// (execute + read + list), `/dev/null` stays writable, and a writable
/// domain root — when one exists — keeps full access. Anything outside
/// those grants is denied by the ruleset itself.
fn landlock_scope(writable_root: Option<&Path>) -> Result<(), ()> {
    if landlock_abi() < 1 {
        return Err(());
    }
    let ruleset = landlock_ruleset(BASE_FS_ACCESS)?;
    landlock_grant(ruleset, Path::new("/"), ACCESS_FS_READ)?;
    landlock_grant(
        ruleset,
        Path::new("/dev/null"),
        ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE,
    )?;
    if let Some(root) = writable_root {
        landlock_grant(ruleset, root, BASE_FS_ACCESS)?;
    }
    landlock_restrict(ruleset)
}

fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn bpf_jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt,
        jf,
        k,
    }
}

/// A default-allow seccomp-bpf filter denying exactly `denied` syscall
/// numbers with `errno`; the allow default keeps the confined program's
/// ordinary work — including its final `execve` — unblocked.
fn seccomp_deny(denied: &[(libc::c_long, u32)]) -> Result<(), ()> {
    let mut insns = vec![bpf_stmt(BPF_LD_ABS_W, SECCOMP_DATA_NR)];
    for &(number, errno) in denied {
        insns.push(bpf_jeq(number as u32, 0, 1));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ERRNO | errno));
    }
    insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    let mut prog = libc::sock_fprog {
        len: insns.len() as u16,
        filter: insns.as_mut_ptr(),
    };
    check(unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    check(unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &mut prog as *mut libc::sock_fprog,
        )
    })
}

fn denied_syscalls(no_children: bool, net_deny: bool) -> Vec<(libc::c_long, u32)> {
    let mut denied = Vec::new();
    if no_children {
        for number in [
            libc::SYS_clone,
            libc::SYS_clone3,
            // AArch64 has only clone and clone3 for process creation.
            #[cfg(not(target_arch = "aarch64"))]
            libc::SYS_fork,
            #[cfg(not(target_arch = "aarch64"))]
            libc::SYS_vfork,
        ] {
            denied.push((number, libc::EPERM as u32));
        }
    }
    if net_deny {
        for number in [libc::SYS_socket, libc::SYS_socketpair] {
            denied.push((number, libc::EACCES as u32));
        }
    }
    denied
}

fn parse_u64_option(value: &str) -> Result<Option<u64>, ()> {
    if value == "max" {
        Ok(None)
    } else {
        value.parse::<u64>().map(Some).map_err(|_| ())
    }
}

fn cgroup_root_default() -> std::path::PathBuf {
    std::path::PathBuf::from("/sys/fs/cgroup")
}

fn cgroup_controllers(root: &Path) -> Result<Vec<String>, ()> {
    let text = std::fs::read_to_string(root.join("cgroup.controllers")).map_err(|_| ())?;
    Ok(text.split_whitespace().map(str::to_owned).collect())
}

fn ensure_subtree_controllers(root: &Path, memory: bool, pids: bool) -> Result<(), ()> {
    let path = root.join("cgroup.subtree_control");
    let current = std::fs::read_to_string(&path).unwrap_or_default();
    let mut additions = Vec::new();
    if memory && !current.split_whitespace().any(|name| name == "memory") {
        additions.push("+memory");
    }
    if pids && !current.split_whitespace().any(|name| name == "pids") {
        additions.push("+pids");
    }
    if !additions.is_empty() {
        std::fs::write(&path, format!("{}\n", additions.join(" "))).map_err(|_| ())?;
    }
    let proven = std::fs::read_to_string(&path).map_err(|_| ())?;
    if memory && !proven.split_whitespace().any(|name| name == "memory") {
        return Err(());
    }
    if pids && !proven.split_whitespace().any(|name| name == "pids") {
        return Err(());
    }
    Ok(())
}

fn memory_dimension_declared(limits: ResourceLimits) -> bool {
    limits.memory_low_bytes.is_some()
        || limits.memory_soft_cap_bytes.is_some()
        || limits.memory_hard_cap_bytes.is_some()
        || limits.swap_max_bytes.is_some()
}

fn write_cgroup_leaf(
    leaf: &Path,
    limits: ResourceLimits,
    include_probe_files: bool,
) -> Result<(), ()> {
    for (file, value) in linux_cgroup_writes(limits) {
        let declared = match file {
            "memory.low" => limits.memory_low_bytes.is_some(),
            "memory.high" => limits.memory_soft_cap_bytes.is_some(),
            "memory.max" => limits.memory_hard_cap_bytes.is_some(),
            "memory.swap.max" => limits.swap_max_bytes.is_some(),
            "pids.max" => limits.max_pids.is_some(),
            _ => false,
        };
        if declared || include_probe_files {
            std::fs::write(leaf.join(file), format!("{value}\n")).map_err(|_| ())?;
        }
    }
    Ok(())
}

/// Create the per-placement cgroup v2 leaf, install every declared limit
/// before the workload image exists, then move this pre-exec process into
/// the leaf. Any failure exits before exec, so there is no degraded child.
fn setup_cgroup(root: &Path, limits: ResourceLimits) -> Result<(), ()> {
    if !limits.requires_enforcement() {
        return Ok(());
    }
    limits.validate().map_err(|_| ())?;
    let memory = memory_dimension_declared(limits);
    let pids = limits.max_pids.is_some();
    let controllers = cgroup_controllers(root)?;
    if memory && !controllers.iter().any(|name| name == "memory") {
        return Err(());
    }
    if pids && !controllers.iter().any(|name| name == "pids") {
        return Err(());
    }
    ensure_subtree_controllers(root, memory, pids)?;
    let leaf = linux_cgroup_path(root, std::process::id());
    if leaf.exists() {
        std::fs::remove_dir(&leaf).map_err(|_| ())?;
    }
    std::fs::create_dir(&leaf).map_err(|_| ())?;
    let outcome = write_cgroup_leaf(&leaf, limits, false).and_then(|()| {
        std::fs::write(
            leaf.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .map_err(|_| ())
    });
    if outcome.is_err() {
        let _ = std::fs::remove_dir(&leaf);
    }
    outcome
}

/// Prove the real cgroup v2 surface in a throwaway leaf: controller
/// availability, subtree delegation, limit writes, usage/PSI files and
/// atomic `cgroup.kill` support. The probe never moves itself into the leaf,
/// so it can remove the directory before reporting.
fn probe_cgroup() -> Result<(), ()> {
    let root = cgroup_root_default();
    let controllers = cgroup_controllers(&root)?;
    if !controllers.iter().any(|name| name == "memory")
        || !controllers.iter().any(|name| name == "pids")
    {
        return Err(());
    }
    ensure_subtree_controllers(&root, true, true)?;
    let leaf = root.join(format!("orditela-probe-{}", std::process::id()));
    if leaf.exists() {
        std::fs::remove_dir(&leaf).map_err(|_| ())?;
    }
    std::fs::create_dir(&leaf).map_err(|_| ())?;
    let probe_limits = ResourceLimits::NONE;
    let outcome = write_cgroup_leaf(&leaf, probe_limits, true).and_then(|()| {
        std::fs::read_to_string(leaf.join("memory.current")).map_err(|_| ())?;
        std::fs::read_to_string(leaf.join("memory.pressure")).map_err(|_| ())?;
        std::fs::read_to_string(leaf.join("memory.events")).map_err(|_| ())?;
        std::fs::write(leaf.join("cgroup.kill"), "1\n").map_err(|_| ())
    });
    let removed = std::fs::remove_dir(&leaf);
    match (outcome, removed) {
        (Ok(()), Ok(())) => Ok(()),
        _ => Err(()),
    }
}

fn report(name: &str, outcome: Result<(), ()>) -> bool {
    match outcome {
        Ok(()) => println!("{name}=ok"),
        Err(()) => println!("{name}=fail"),
    }
    let _ = std::io::stdout().flush();
    outcome.is_ok()
}

/// Exercise every confinement primitive for real inside this
/// single-use process and print one `<name>=ok|fail` line each. The
/// sequence ends inside the same restrictions a real placement gets —
/// landlocked and seccomp-filtered — so a stage's success is proof,
/// not configuration.
fn probe() -> ExitCode {
    report("cgroup", probe_cgroup());
    report("userns", enter_userns());
    report("mountns", enter_mountns());
    report("netns", enter_netns());
    report(
        "landlock",
        landlock_scope(None).and_then(|()| {
            // Deny-everything scope must now refuse a real open.
            let denied =
                unsafe { libc::open(c"/etc/passwd".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if denied < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
                Ok(())
            } else {
                Err(())
            }
        }),
    );
    report(
        "seccomp",
        seccomp_deny(&[(libc::SYS_getppid, libc::EPERM as u32)]).and_then(|()| {
            let result = unsafe { libc::syscall(libc::SYS_getppid) };
            if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                Ok(())
            } else {
                Err(())
            }
        }),
    );
    // The report lines are the verdict: the adapter proves each
    // declared dimension from them, so the probe always exits
    // successfully once every stage ran.
    ExitCode::SUCCESS
}

struct Placement {
    fs: bool,
    net: bool,
    child: bool,
    resources: ResourceLimits,
    cgroup_root: std::path::PathBuf,
    writable_root: Option<std::path::PathBuf>,
    program: std::ffi::OsString,
    args: Vec<String>,
}

fn parse(args: &[String]) -> Result<Placement, String> {
    let mut placement = Placement {
        fs: false,
        net: false,
        child: false,
        resources: ResourceLimits::NONE,
        cgroup_root: cgroup_root_default(),
        writable_root: None,
        program: std::ffi::OsString::new(),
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
        } else if let Some(value) = arg.strip_prefix("--cgroup-root=") {
            placement.cgroup_root = Path::new(value).to_path_buf();
        } else if let Some(value) = arg.strip_prefix("--memory-low=") {
            placement.resources.memory_low_bytes =
                parse_u64_option(value).map_err(|_| "invalid --memory-low")?;
        } else if let Some(value) = arg.strip_prefix("--memory-soft=") {
            placement.resources.memory_soft_cap_bytes =
                parse_u64_option(value).map_err(|_| "invalid --memory-soft")?;
        } else if let Some(value) = arg.strip_prefix("--memory-hard=") {
            placement.resources.memory_hard_cap_bytes =
                parse_u64_option(value).map_err(|_| "invalid --memory-hard")?;
        } else if let Some(value) = arg.strip_prefix("--swap-max=") {
            placement.resources.swap_max_bytes =
                parse_u64_option(value).map_err(|_| "invalid --swap-max")?;
        } else if let Some(value) = arg.strip_prefix("--max-pids=") {
            placement.resources.max_pids =
                parse_u64_option(value).map_err(|_| "invalid --max-pids")?;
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

/// Apply the declared confinement then `execve` the target in place.
/// Every step that cannot be proven exits before exec — a placement
/// never degrades into an unconfined image.
fn confine(placement: &Placement) -> ExitCode {
    let fail = |stage: &str| -> ExitCode {
        eprintln!("orditela-zygote: {stage} failed");
        ExitCode::from(70)
    };
    if placement.resources.validate().is_err()
        || setup_cgroup(&placement.cgroup_root, placement.resources).is_err()
    {
        return fail("cgroup");
    }
    if (placement.fs || placement.net) && enter_userns().is_err() {
        return fail("userns");
    }
    if placement.fs {
        if enter_mountns().is_err() {
            return fail("mountns");
        }
        if landlock_scope(placement.writable_root.as_deref()).is_err() {
            return fail("landlock");
        }
    }
    if placement.net && enter_netns().is_err() {
        return fail("netns");
    }
    let denied = denied_syscalls(placement.child, placement.net);
    if !denied.is_empty() && seccomp_deny(&denied).is_err() {
        return fail("seccomp");
    }
    // In-place execve: fresh image, independent ASLR — the confiner is
    // gone and never returns across this barrier.
    let error = Command::new(&placement.program)
        .args(&placement.args)
        .exec();
    eprintln!("orditela-zygote: exec failed: {error}");
    ExitCode::from(126)
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--probe") {
        return probe();
    }
    match parse(&args) {
        Ok(placement) => confine(&placement),
        Err(error) => {
            eprintln!("orditela-zygote: {error}");
            ExitCode::from(64)
        }
    }
}
