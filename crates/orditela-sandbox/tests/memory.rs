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
    Adapter, Domain, Isolation, MemoryEnforcementOutcome, ResourceBudgetReason, ResourceEvent,
    ResourceLimits, Seatbelt, place,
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

fn stress_pids() -> Vec<u32> {
    let output = Command::new("/usr/bin/pgrep")
        .args(["-f", "orditela-memory-stress"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

fn wait_for_stress_count(count: usize, timeout: Duration) -> Vec<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        let pids = stress_pids();
        if pids.len() >= count {
            return pids;
        }
        assert!(Instant::now() < deadline, "stress tree did not start");
        thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_no_stress(timeout: Duration) -> Result<(), Vec<u32>> {
    let deadline = Instant::now() + timeout;
    loop {
        let pids = stress_pids();
        if pids.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(pids);
        }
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
    adapter.enforces(spec, &domain).unwrap();

    // Parent 8 MiB + child 24 MiB + grandchild 48 MiB. Every byte is
    // non-compressible anonymous memory, so Darwin's physical footprint must
    // account for all three generations.
    let mut confined = place(&adapter, spec, &domain, &stress(&["8", "24", "48"])).unwrap();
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
    // Give launchd one short reap turn for grandchildren that were re-parented
    // during SIGKILL, then prove no live fixture process remains anywhere.
    thread::sleep(Duration::from_millis(100));
    let pgrep = Command::new("/usr/bin/pgrep")
        .args(["-f", "orditela-memory-stress"])
        .output()
        .unwrap();
    assert!(
        !pgrep.status.success() && pgrep.stdout.is_empty(),
        "orphaned memory-stress process survived eviction: {}",
        String::from_utf8_lossy(&pgrep.stdout)
    );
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
    let mut confined = place(&adapter, spec, &domain, &stress(&["1", "1", "1"])).unwrap();
    let guard_pid = confined.id();
    let started = wait_for_stress_count(3, Duration::from_secs(5));
    assert!(started.len() >= 3, "incomplete stress tree: {started:?}");

    let killed = Command::new("/bin/kill")
        .args(["-KILL", &guard_pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = confined.wait().unwrap();
    assert_eq!(status.code(), None, "guard should itself receive SIGKILL");

    if let Err(leftover) = wait_for_no_stress(Duration::from_secs(3)) {
        for pid in &leftover {
            let _ = Command::new("/bin/kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
        panic!("orphaned memory-stress processes survived guard SIGKILL: {leftover:?}");
    }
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
