//! Live-restore acceptance: a synthetic host spawns a detached
//! `orditela-shim` daemon and exits for real; the daemon keeps running
//! its long workload, a fresh host discovers it by scanning the shim
//! directory and reattaches at its sequence cursor, collecting every
//! event exactly once through the end — and the in-doubt effect settles
//! with exactly one external write.
#![cfg(unix)]

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use orditela_shim::{Attachment, Collector, Descriptor, EventKind, discover, endpoint};

const SHIM_BIN: &str = env!("CARGO_BIN_EXE_orditela-shim");
const EVENTS: u64 = 14;
const DOMAIN: &str = "dom-reattach";

struct ScratchDir {
    path: std::path::PathBuf,
}

impl ScratchDir {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..100 {
            let ordinal = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = std::path::PathBuf::from(format!(
                ".orditela-shim-test-{}-{ordinal}",
                std::process::id()
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to create a relative scratch directory: {error}"),
            }
        }
        panic!("failed to allocate a relative scratch directory")
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct DaemonChild(Child);

impl Drop for DaemonChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_descriptor(dir: &Path) -> Descriptor {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(descriptor) = discover(dir).into_iter().next() {
            return descriptor;
        }
        assert!(Instant::now() < deadline, "shim did not register");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Wait until a descriptor resolves to a live endpoint, or give up after
/// the bounded spawn window.
fn wait_for_shim(dir: &Path) -> Descriptor {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        for descriptor in discover(dir) {
            if Attachment::attach(&descriptor, 0).is_ok() {
                return descriptor;
            }
        }
        assert!(Instant::now() < deadline, "shim did not become attachable");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn kill_shim(dir: &Path) {
    if let Some(descriptor) = discover(dir).first() {
        let _ = Command::new("/bin/kill")
            .arg("-9")
            .arg(descriptor.pid.to_string())
            .status();
    }
}

fn outcome_writes(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("outcome.log"))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

#[cfg(target_os = "macos")]
fn seatbelt_control_available() -> bool {
    Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(deny default)(allow mach*)(allow sysctl*)(allow ipc*)(allow signal)(allow file-read*)(allow file-write*)(allow process*)(allow network*)")
        .arg("/usr/bin/true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(target_os = "macos")]
fn memory_enforceable() -> bool {
    use orditela_sandbox::{Adapter, Domain, Isolation, Refusal, ResourceLimits};

    static ENFORCEABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENFORCEABLE.get_or_init(|| {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_soft_cap_bytes: Some(64 * 1024 * 1024),
                memory_hard_cap_bytes: Some(96 * 1024 * 1024),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        let domain = Domain::read_only();
        let adapter = match orditela_sandbox::platform() {
            Ok(adapter) => adapter,
            Err(Refusal::Unavailable) => {
                if seatbelt_control_available() {
                    panic!(
                        "platform memory confinement unavailable while the control profile applied"
                    );
                }
                return false;
            }
            Err(refusal) => panic!("unexpected memory confinement failure: {refusal}"),
        };
        match adapter.enforces(spec, &domain) {
            Ok(()) => true,
            Err(Refusal::Unavailable) => {
                if seatbelt_control_available() {
                    panic!("exact Seatbelt profile refused while the control profile applied");
                }
                let command = Command::new("/usr/bin/true");
                assert_eq!(
                    orditela_sandbox::place(&adapter, spec, &domain, &command).unwrap_err(),
                    Refusal::Unavailable
                );
                let scope = ScratchDir::new();
                let output = Command::new(SHIM_BIN)
                    .args([
                        "exec",
                        "--memory-scope-dir",
                        scope.path().to_str().unwrap(),
                        "--",
                        "/usr/bin/true",
                    ])
                    .output()
                    .unwrap();
                assert_ne!(output.status.code(), Some(0));
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("memory workload placement refused")
                );
                std::thread::sleep(Duration::from_millis(200));
                false
            }
            Err(refusal) => panic!("unexpected memory confinement failure: {refusal}"),
        }
    })
}

#[cfg(target_os = "linux")]
fn memory_enforceable() -> bool {
    use orditela_sandbox::{Adapter, Domain, Isolation, Linux, Refusal, ResourceLimits, place};

    static ENFORCEABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENFORCEABLE.get_or_init(|| {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_soft_cap_bytes: Some(64 * 1024 * 1024),
                memory_hard_cap_bytes: Some(96 * 1024 * 1024),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        let domain = Domain::read_only();
        let adapter = || Linux::at(Path::new(SHIM_BIN).with_file_name("orditela-zygote"));
        let command = Command::new("/usr/bin/true");
        match adapter().enforces(spec, &domain) {
            Ok(()) => true,
            Err(refusal @ (Refusal::Unavailable | Refusal::Dimension("memory_cap"))) => {
                assert_eq!(
                    place(&adapter(), spec, &domain, &command).unwrap_err(),
                    refusal
                );
                false
            }
            Err(refusal) => panic!("unexpected memory confinement failure: {refusal}"),
        }
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn memory_enforceable() -> bool {
    true
}

fn unix_socket_transport_available() -> bool {
    let probe = ScratchDir::new();
    match UnixListener::bind(endpoint(probe.path(), "transport-probe")) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(error) => panic!("unexpected shim transport probe failure: {error}"),
    }
}

#[test]
fn run_with_a_relative_dir_discovers_the_attachable_endpoint() {
    if !unix_socket_transport_available() {
        return;
    }
    let temp = ScratchDir::new();
    let dir = temp.path().join("nested");
    let child = Command::new(SHIM_BIN)
        .args(["run", "--dir", &dir.to_string_lossy(), "--events", "1"])
        .spawn()
        .unwrap();
    let _child = DaemonChild(child);

    let descriptor = wait_for_descriptor(&dir);
    assert_eq!(descriptor.socket, endpoint(&dir, "shim"));
    assert!(Attachment::attach(&descriptor, 0).is_ok());
}

/// The host process exits for real mid-workload (spawned `host-sim`
/// returns after detaching the daemon). The daemon survives with its own
/// process group; the restarted host scans, reattaches, and replays
/// strictly past its cursor — every event exactly once, `InDoubt`
/// settlement exactly once, external writes == 1.
#[cfg(unix)]
#[test]
fn host_exit_and_reattach_collects_the_complete_event_stream() {
    if !unix_socket_transport_available() {
        return;
    }
    let temp = ScratchDir::new();
    let dir = temp.path().join("shim");
    // The first host spawns the daemon and exits — a real process exit.
    let status = Command::new(SHIM_BIN)
        .args([
            "host-sim",
            "--dir",
            &dir.to_string_lossy(),
            "--shim",
            SHIM_BIN,
            "--domain",
            DOMAIN,
            "--events",
            &EVENTS.to_string(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let descriptor = wait_for_shim(&dir);
    let pid = descriptor.pid;

    // Host 1 attaches mid-flight and takes a few events.
    let mut collector = Collector::new();
    let mut first = Attachment::attach(&descriptor, 0).unwrap();
    for _ in 0..4 {
        if let Some(event) = first.next_event().unwrap() {
            collector.offer(event);
        }
    }
    drop(first); // host 1 disconnects mid-workload — never a stop.
    let cursor = collector.cursor();
    assert!(cursor > 0);

    // Host 2 (post-"restart") rediscovers the same live shim and
    // reattaches at the cursor — replay serves only the gap.
    let descriptor = wait_for_shim(&dir);
    assert_eq!(descriptor.pid, pid);
    let mut second = Attachment::attach(&descriptor, cursor).unwrap();
    while let Some(event) = second.next_event().unwrap() {
        collector.offer(event);
    }

    // A third attach from zero replays the durable WAL; dedup keeps the
    // union exactly once.
    let mut third = Attachment::attach(&descriptor, 0).unwrap();
    while let Some(event) = third.next_event().unwrap() {
        collector.offer(event);
    }

    let events = collector.events();
    let max_seq = events.iter().map(|event| event.seq).max().unwrap();
    assert_eq!(events.len() as u64, max_seq);
    let seqs: Vec<u64> = events.iter().map(|event| event.seq).collect();
    assert_eq!(seqs, (1..=max_seq).collect::<Vec<u64>>());

    // The workload emitted N outputs, one in-doubt, one settle, one finish.
    let outputs = events
        .iter()
        .filter(|event| event.kind == EventKind::Output)
        .count();
    assert_eq!(outputs as u64, EVENTS);
    let indoubts: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::InDoubt)
        .collect();
    assert_eq!(indoubts.len(), 1);
    let settled: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::Settled)
        .collect();
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].effect, indoubts[0].effect);
    assert_eq!(events.last().unwrap().kind, EventKind::Finished);
    // The external side effect committed exactly once across every
    // reattach.
    assert_eq!(outcome_writes(&dir), 1);
    kill_shim(&dir);
}

#[cfg(unix)]
#[test]
fn competing_exec_invocations_share_one_weighted_memory_scope() {
    if !unix_socket_transport_available() || !memory_enforceable() {
        return;
    }
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let directory = ScratchDir::new();
    let scope = directory.path().join("scope");
    let spawn_exec = |weight: &str| {
        Command::new(SHIM_BIN)
            .args([
                "exec",
                "--memory-priority-weight",
                weight,
                "--host-headroom",
                "0",
                "--memory-scope-dir",
                scope.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                "sleep 1",
            ])
            .spawn()
            .unwrap()
    };
    let mut first = spawn_exec("5");
    let mut second = spawn_exec("7");

    let socket = orditela_shim::endpoint(&scope, "memory-scope");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Ok(mut stream) = UnixStream::connect(&socket) {
            stream
                .write_all(
                    b"STATUS
",
                )
                .unwrap();
            let mut line = String::new();
            if BufReader::new(stream).read_line(&mut line).is_ok() {
                let parts: Vec<&str> = line.trim_end().split(' ').collect();
                if parts.len() == 3 && parts[1] == "2" {
                    break line.trim_end().to_owned();
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "competing exec invocations did not share one memory scope"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status, "STATUS 2 12");
    assert_eq!(first.wait().unwrap().code(), Some(0));
    assert_eq!(second.wait().unwrap().code(), Some(0));
}

#[cfg(target_os = "macos")]
#[test]
fn exec_returns_structured_resource_budget_exceeded_receipt() {
    if !memory_enforceable() {
        return;
    }
    let shim = SHIM_BIN;
    let stress = std::path::Path::new(shim).with_file_name("orditela-memory-stress");
    assert!(stress.is_file(), "memory stress helper was not built");
    let directory = ScratchDir::new();
    let receipt = directory.path().join("budget-receipt.json");
    let output = Command::new(shim)
        .args([
            "exec",
            "--memory-priority-weight",
            "7",
            "--memory-scope-dir",
            directory.path().join("scope").to_str().unwrap(),
            "--host-headroom",
            "0",
            "--memory-soft",
            "16777216",
            "--memory-hard",
            "25165824",
            "--receipt",
            receipt.to_str().unwrap(),
            "--",
            stress.to_str().unwrap(),
            "32",
            "0",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(75));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"kind\":\"resource_budget_exceeded\""));
    assert!(stdout.contains("\"priority_weight\":7"));
    assert!(stdout.contains("\"soft_cap_bytes\":16777216"));
    assert!(stdout.contains("\"hard_cap_bytes\":25165824"));
    assert!(stdout.contains("HardCapExceeded") || stdout.contains("resource_budget_exceeded"));
    let written = std::fs::read_to_string(receipt).unwrap();
    assert_eq!(written.trim(), stdout.trim());
    assert!(!stdout.contains(std::env::home_dir().unwrap().to_str().unwrap()));
}

#[cfg(target_os = "macos")]
#[test]
fn exec_exit_75_without_platform_budget_evidence_is_an_ordinary_exit() {
    if !memory_enforceable() {
        return;
    }
    let shim = env!("CARGO_BIN_EXE_orditela-shim");
    let directory = ScratchDir::new();
    let receipt = directory.path().join("budget-receipt.json");
    let output = Command::new(shim)
        .args([
            "exec",
            "--memory-scope-dir",
            directory.path().join("scope").to_str().unwrap(),
            "--memory-soft",
            "67108864",
            "--memory-hard",
            "134217728",
            "--receipt",
            receipt.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "exit 75",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(75));
    assert!(
        !receipt.exists(),
        "ordinary exit 75 produced a false budget receipt"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("resource_budget_exceeded"),
        "ordinary exit 75 was reported as a budget eviction"
    );
}
