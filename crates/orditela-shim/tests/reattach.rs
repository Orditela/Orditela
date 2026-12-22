//! Live-restore acceptance: a synthetic host spawns a detached
//! `orditela-shim` daemon and exits for real; the daemon keeps running
//! its long workload, a fresh host discovers it by scanning the shim
//! directory and reattaches at its sequence cursor, collecting every
//! event exactly once through the end — and the in-doubt effect settles
//! with exactly one external write.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use orditela_shim::{Attachment, Collector, Descriptor, EventKind, discover};

const SHIM_BIN: &str = env!("CARGO_BIN_EXE_orditela-shim");
const EVENTS: u64 = 14;
const DOMAIN: &str = "dom-reattach";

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

/// The host process exits for real mid-workload (spawned `host-sim`
/// returns after detaching the daemon). The daemon survives with its own
/// process group; the restarted host scans, reattaches, and replays
/// strictly past its cursor — every event exactly once, `InDoubt`
/// settlement exactly once, external writes == 1.
#[cfg(unix)]
#[test]
fn host_exit_and_reattach_collects_the_complete_event_stream() {
    let temp = tempfile::tempdir().unwrap();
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
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let directory = tempfile::tempdir().unwrap();
    let scope = directory.path().join("scope");
    let spawn_exec = |weight: &str| {
        Command::new(SHIM_BIN)
            .args([
                "exec",
                "--memory-priority-weight",
                weight,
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
    let shim = SHIM_BIN;
    let stress = std::path::Path::new(shim).with_file_name("orditela-memory-stress");
    assert!(stress.is_file(), "memory stress helper was not built");
    let directory = tempfile::tempdir().unwrap();
    let receipt = directory.path().join("budget-receipt.json");
    let output = Command::new(shim)
        .args([
            "exec",
            "--memory-priority-weight",
            "7",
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
    let shim = env!("CARGO_BIN_EXE_orditela-shim");
    let directory = tempfile::tempdir().unwrap();
    let receipt = directory.path().join("budget-receipt.json");
    let output = Command::new(shim)
        .args([
            "exec",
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
