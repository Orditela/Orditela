//! Live macOS process-tree memory enforcement acceptance. The workload is
//! real: a parent retains anonymous pages while its child and grandchild do
//! the same. The guard must measure all three generations, duty-cycle the
//! tree at the dynamic soft cap, apply a runtime hard-cap update, and leave
//! no orphaned descendant after eviction.
#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader};
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use orditela_sandbox::{
    Adapter, Domain, Isolation, MemoryEnforcementOutcome, Refusal, ResourceBudgetReason,
    ResourceEvent, ResourceLimits, Seatbelt, place,
};

const GUARD: &str = env!("CARGO_BIN_EXE_orditela-darwin-guard");
const STRESS: &str = env!("CARGO_BIN_EXE_orditela-memory-stress");
const MIB: u64 = 1024 * 1024;

static LIVE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LIVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn adapter() -> Seatbelt {
    Seatbelt::at("/usr/bin/sandbox-exec").with_guard(GUARD)
}

fn memory_spec(resources: ResourceLimits) -> Isolation {
    Isolation {
        no_children: false,
        resources,
        ..Isolation::strict()
    }
}

fn stress(args: &[&str]) -> Command {
    let mut command = Command::new(STRESS);
    command.args(args);
    command
}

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

/// True only when this host can apply the exact Seatbelt profile. Where the
/// ambient sandbox already denies nested confinement, prove placement still
/// refuses closed and omit only the impossible live-spawn assertions.
fn enforceable(adapter: &Seatbelt, spec: Isolation, domain: &Domain) -> bool {
    match adapter.enforces(spec, domain) {
        Ok(()) => true,
        Err(Refusal::Unavailable) => {
            if seatbelt_control_available() {
                panic!("exact Seatbelt profile refused while the control profile applied");
            }
            assert_eq!(
                place(adapter, spec, domain, &stress(&["0", "0", "0"])).unwrap_err(),
                Refusal::Unavailable
            );
            false
        }
        Err(refusal) => panic!("unexpected memory confinement failure: {refusal}"),
    }
}

fn stress_tree(stdout: std::process::ChildStdout) -> Vec<u32> {
    let (tx, rx) = channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().take(3) {
            tx.send(line.unwrap().parse::<u32>().unwrap()).unwrap();
        }
    });
    let mut pids = (0..3)
        .map(|_| {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("stress process did not start")
        })
        .collect::<Vec<_>>();
    pids.sort_unstable();
    pids.dedup();
    assert_eq!(pids.len(), 3);
    pids
}

fn assert_reaped(pids: &[u32]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let selection = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    loop {
        let output = Command::new("/bin/ps")
            .args(["-p", &selection, "-o", "pid="])
            .output()
            .unwrap();
        assert!(output.stderr.is_empty(), "{output:?}");
        if output.status.code() == Some(1) && output.stdout.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "stress processes survived: {output:?}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn event_stream(stderr: std::process::ChildStderr) -> Receiver<ResourceEvent> {
    let (sender, receiver) = channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else {
                break;
            };
            if let Some(event) = orditela_sandbox::parse_resource_event(&line)
                && sender.send(event).is_err()
            {
                break;
            }
        }
    });
    receiver
}

fn wait_for(
    receiver: &Receiver<ResourceEvent>,
    timeout: Duration,
    mut wanted: impl FnMut(ResourceEvent) -> Option<ResourceEvent>,
) -> ResourceEvent {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for a resource event"
        );
        let event = match receiver.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("resource event stream disconnected")
            }
        };
        if let Some(event) = wanted(event) {
            return event;
        }
    }
}

#[test]
fn process_tree_is_measured_throttled_updated_and_evicted_without_orphans() {
    let _serial = lock();
    let soft = 48 * MIB;
    let initial_hard = 192 * MIB;
    let lowered_hard = 64 * MIB;
    let initial = ResourceLimits {
        memory_soft_cap_bytes: Some(soft),
        memory_hard_cap_bytes: Some(initial_hard),
        max_pids: Some(8),
        ..ResourceLimits::NONE
    };
    let domain = Domain::read_only();
    let spec = memory_spec(initial);
    let adapter = adapter();
    if !enforceable(&adapter, spec, &domain) {
        return;
    }

    // Parent 8 MiB + child 24 MiB + grandchild 48 MiB. Every byte is
    // non-compressible anonymous memory, so Darwin's physical footprint must
    // account for all three generations.
    let mut confined = place(
        &adapter,
        spec,
        &domain,
        &stress(&["8", "24", "48", "--announce-pids"]),
    )
    .unwrap();
    let started = stress_tree(confined.take_stdout().unwrap());
    let stderr = confined.take_stderr().unwrap();
    let events = event_stream(stderr);

    let throttle = wait_for(&events, Duration::from_secs(20), |event| match event {
        ResourceEvent::Throttle(throttle) if throttle.process_count >= 3 => Some(event),
        _ => None,
    });
    let ResourceEvent::Throttle(throttle) = throttle else {
        unreachable!()
    };
    assert!(
        throttle.resident_bytes > soft,
        "soft-cap measurement was too small"
    );
    assert_eq!(throttle.effective_soft_cap_bytes, Some(soft));
    assert_eq!(throttle.effective_hard_cap_bytes, Some(initial_hard));
    assert!(throttle.duty_milli > 0 && throttle.duty_milli < 1_000);

    // The runtime update is a complete replacement record: same soft cap,
    // lower hard cap below the measured tree footprint. It must be applied
    // while the tree is under controlled throttling.
    confined
        .update_resource_limits(ResourceLimits {
            memory_soft_cap_bytes: Some(soft),
            memory_hard_cap_bytes: Some(lowered_hard),
            max_pids: Some(8),
            ..ResourceLimits::NONE
        })
        .unwrap();

    let exceeded = wait_for(&events, Duration::from_secs(20), |event| match event {
        ResourceEvent::Exceeded(_) => Some(event),
        _ => None,
    });
    let ResourceEvent::Exceeded(exceeded) = exceeded else {
        unreachable!()
    };
    assert_eq!(exceeded.reason, ResourceBudgetReason::HardCapExceeded);
    assert!(exceeded.process_count >= 3);
    assert!(exceeded.resident_bytes > lowered_hard);
    assert_eq!(exceeded.effective_soft_cap_bytes, Some(soft));
    assert_eq!(exceeded.effective_hard_cap_bytes, Some(lowered_hard));

    let status = confined.wait().unwrap();
    assert_eq!(status.code(), Some(75));
    assert_reaped(&started);
}

#[test]
fn guard_sigkill_still_reaps_entire_process_tree_without_orphans() {
    let _serial = lock();
    let resources = ResourceLimits {
        memory_hard_cap_bytes: Some(512 * MIB),
        max_pids: Some(8),
        ..ResourceLimits::NONE
    };
    let domain = Domain::read_only();
    let spec = memory_spec(resources);
    let adapter = adapter();
    if !enforceable(&adapter, spec, &domain) {
        return;
    }
    let mut confined = place(
        &adapter,
        spec,
        &domain,
        &stress(&["1", "1", "1", "--announce-pids"]),
    )
    .unwrap();
    let guard_pid = confined.id();
    let started = stress_tree(confined.take_stdout().unwrap());

    let killed = Command::new("/bin/kill")
        .args(["-KILL", &guard_pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = confined.wait().unwrap();
    assert_eq!(status.code(), None, "guard should itself receive SIGKILL");

    assert_reaped(&started);
}

#[test]
fn hard_cap_eviction_returns_structured_resource_budget_exceeded() {
    let _serial = lock();
    let hard = 24 * MIB;
    let resources = ResourceLimits {
        memory_hard_cap_bytes: Some(hard),
        ..ResourceLimits::NONE
    };
    let domain = Domain::read_only();
    let spec = memory_spec(resources);
    let adapter = adapter();
    if !enforceable(&adapter, spec, &domain) {
        return;
    }
    let confined = place(&adapter, spec, &domain, &stress(&["32", "0", "0"])).unwrap();
    let outcome = confined.wait_with_memory_output().unwrap();
    let MemoryEnforcementOutcome::ResourceBudgetExceeded { exceeded, output } = outcome else {
        panic!("hard-cap eviction did not produce a structured result");
    };
    assert_eq!(exceeded.reason, ResourceBudgetReason::HardCapExceeded);
    assert_eq!(exceeded.effective_hard_cap_bytes, Some(hard));
    assert!(exceeded.resident_bytes > hard);
    assert!(!output.status.success());
}
