//! Windows confinement conformance: a real `orditela-winbox` confiner
//! must keep a placed child inside its declared `Isolation` — writes
//! confined to the domain root, no network, no child processes, and a
//! scrubbed environment. Runs on Windows CI only; other platforms
//! compile it empty.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, Instant};

use orditela_sandbox::{
    Adapter, AppContainer, Domain, Isolation, ResourceLimits, Standby, place,
    windows_job_query_args, windows_job_terminate_args,
};

fn adapter() -> AppContainer {
    AppContainer::at(env!("CARGO_BIN_EXE_orditela-winbox"))
}

fn winbox(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_orditela-winbox"));
    command.args(args);
    command
}

fn run(adapter: &AppContainer, spec: Isolation, domain: &Domain, command: &Command) -> i32 {
    let mut child = place(adapter, spec, domain, command).unwrap();
    child.wait().unwrap().code().unwrap_or(-1)
}

/// Filesystem scope: outside the domain root writes are denied; inside
/// the ACL-granted root they succeed.
#[test]
fn confined_write_stays_inside_the_domain_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let adapter = adapter();
    let domain = Domain::writable(&root, BTreeMap::new()).unwrap();
    let spec = Isolation {
        fs_scoped: true,
        ..Isolation::default()
    };
    adapter.enforces(spec, &domain).unwrap();

    let outside = dir.path().join("outside.tmp");
    assert_ne!(
        run(
            &adapter,
            spec,
            &domain,
            &winbox(&["--try-write", &outside.to_string_lossy()])
        ),
        0,
        "a write outside the domain root must be denied"
    );
    assert!(!outside.exists());

    let inside = root.join("inside.tmp");
    assert_eq!(
        run(
            &adapter,
            spec,
            &domain,
            &winbox(&["--try-write", &inside.to_string_lossy()])
        ),
        0,
        "a write inside the domain root must succeed"
    );
    assert!(inside.is_file());
}

/// Network denial: a capability-less AppContainer child cannot reach a
/// listener on the same host.
#[test]
fn confined_child_cannot_reach_a_same_host_listener() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let adapter = adapter();
    let domain = Domain::writable(dir.path(), BTreeMap::new()).unwrap();
    let spec = Isolation {
        net_deny: true,
        ..Isolation::default()
    };
    adapter.enforces(spec, &domain).unwrap();
    assert_ne!(
        run(
            &adapter,
            spec,
            &domain,
            &winbox(&["--try-connect", &port.to_string()])
        ),
        0,
        "a confined child must not open network connections"
    );
}

/// Child denial: inside the `ACTIVE_PROCESS` = 1 job the confined
/// process cannot spawn a process of its own.
#[test]
fn confined_child_cannot_spawn_processes() {
    let dir = tempfile::tempdir().unwrap();
    let adapter = adapter();
    let domain = Domain::writable(dir.path(), BTreeMap::new()).unwrap();
    let spec = Isolation {
        no_children: true,
        ..Isolation::default()
    };
    adapter.enforces(spec, &domain).unwrap();
    assert_ne!(
        run(&adapter, spec, &domain, &winbox(&["--try-spawn"])),
        0,
        "a confined child must not spawn its own children"
    );
}

/// Environment custody: the ambient variable never crosses into the
/// confined child; the domain's explicit map does.
#[test]
fn confined_child_sees_only_the_domain_environment() {
    unsafe {
        std::env::set_var("ORDITELA_WINBOX_AMBIENT", "1");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut env = BTreeMap::new();
    env.insert("ORDITELA_WINBOX_MARKER".to_owned(), "1".to_owned());
    let adapter = adapter();
    let domain = Domain::writable(dir.path(), env).unwrap();
    let spec = Isolation {
        scrub_env: true,
        ..Isolation::default()
    };
    assert_ne!(
        run(
            &adapter,
            spec,
            &domain,
            &winbox(&["--try-env", "ORDITELA_WINBOX_AMBIENT"])
        ),
        0,
        "an ambient variable must not cross into the confined child"
    );
    assert_eq!(
        run(
            &adapter,
            spec,
            &domain,
            &winbox(&["--try-env", "ORDITELA_WINBOX_MARKER"])
        ),
        0,
        "the domain's explicit environment must reach the child"
    );
}

/// Resource eviction opens the job with termination rights and terminates the
/// complete job tree, including descendants spawned by the confined payload.
#[test]
fn job_terminate_ends_the_complete_job_tree() {
    use std::io::{BufRead, BufReader};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    fn process_alive(pid: u32) -> bool {
        const QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let process = OpenProcess(QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return false;
            }
            let mut code = 0;
            let read = GetExitCodeProcess(process, &mut code);
            CloseHandle(process);
            read != 0 && code == STILL_ACTIVE
        }
    }

    let adapter = adapter();
    let domain = Domain::read_only();
    let spec = Isolation {
        resources: ResourceLimits {
            memory_soft_cap_bytes: Some(64 * 1024 * 1024),
            memory_hard_cap_bytes: Some(128 * 1024 * 1024),
            max_pids: Some(8),
            ..ResourceLimits::NONE
        },
        ..Isolation::default()
    };
    let mut confined = place(&adapter, spec, &domain, &winbox(&["--spawn-sleeper"])).unwrap();
    let owner = confined.id();
    let stdout = confined.take_stdout().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let line = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("confined payload did not report its descendant pid");
    let descendant: u32 = line
        .strip_prefix("child_pid=")
        .and_then(|pid| pid.parse().ok())
        .expect("malformed descendant pid line");
    assert!(process_alive(descendant));

    let terminated = Command::new(env!("CARGO_BIN_EXE_orditela-winbox"))
        .args(windows_job_terminate_args(owner))
        .output()
        .unwrap();
    assert!(
        terminated.status.success(),
        "job terminate failed: {}",
        String::from_utf8_lossy(&terminated.stderr)
    );
    assert_eq!(confined.wait().unwrap().code(), Some(75));
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_alive(descendant) {
        assert!(
            Instant::now() < deadline,
            "job descendant survived termination"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Sterile standby workers nest winbox on Windows because there is no
/// in-place `exec`; runtime resource control still targets the worker-owned
/// Job Object rather than the standby helper's absent job.
#[test]
fn standby_resource_update_controls_the_nested_winbox_job() {
    let adapter = adapter();
    let domain = Domain::read_only();
    let spec = Isolation {
        resources: ResourceLimits {
            memory_soft_cap_bytes: Some(64 * 1024 * 1024),
            memory_hard_cap_bytes: Some(128 * 1024 * 1024),
            max_pids: Some(4),
            ..ResourceLimits::NONE
        },
        ..Isolation::default()
    };
    let mut pool =
        Standby::spawn(1, &mut Command::new(env!("CARGO_BIN_EXE_orditela-standby"))).unwrap();
    let mut worker = pool
        .specialize(&adapter, spec, &domain, &winbox(&["--sleep-ms", "5000"]))
        .unwrap();
    let owner = worker.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let query = Command::new(env!("CARGO_BIN_EXE_orditela-winbox"))
            .args(windows_job_query_args(owner))
            .output()
            .unwrap();
        if query.status.success() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "standby winbox job did not appear"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let soft = 48 * 1024 * 1024;
    worker
        .update_resource_limits(ResourceLimits {
            memory_soft_cap_bytes: Some(soft),
            memory_hard_cap_bytes: Some(96 * 1024 * 1024),
            max_pids: Some(3),
            ..ResourceLimits::NONE
        })
        .unwrap();
    let query = Command::new(env!("CARGO_BIN_EXE_orditela-winbox"))
        .args(windows_job_query_args(owner))
        .output()
        .unwrap();
    assert!(
        query.status.success(),
        "job query failed: {}",
        String::from_utf8_lossy(&query.stderr)
    );
    let stdout = String::from_utf8_lossy(&query.stdout);
    assert!(
        stdout.contains(&format!("job_memory_limit_bytes={soft}")),
        "updated job memory limit missing: {stdout}"
    );
    assert_eq!(worker.wait().unwrap().code(), Some(0));
}

/// The probe proves the primitives it claims, so a refusal is a fact
/// about this host — never a guess.
#[test]
fn probe_reports_enforced_primitives() {
    let output = Command::new(env!("CARGO_BIN_EXE_orditela-winbox"))
        .arg("--probe")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for primitive in ["job", "appcontainer", "fs", "net", "children"] {
        assert!(
            text.lines()
                .any(|line| line.trim() == format!("{primitive}=ok")),
            "{primitive} must be proven, probe said:\n{text}"
        );
    }
}
