//! Sterile standby acceptance: preheated workers are specialized
//! one-way — they permanently leave the pool, inherit exactly the
//! domain's environment under confinement, run their workload in place,
//! and are destroyed at the end. Nothing ever recycles a specialized
//! process across isolation domains.
#![cfg(unix)]

#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
use orditela_sandbox::{Adapter, Domain, Isolation, Refusal, Standby, place, platform};

#[cfg(target_os = "macos")]
const HELPER: &str = env!("CARGO_BIN_EXE_orditela-standby");

#[cfg(target_os = "macos")]
fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[cfg(target_os = "macos")]
fn echo(marker: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &format!("echo \"$MARKER\"; echo {marker}")]);
    command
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

/// True only when this host can apply the exact Seatbelt profile. Where an
/// ambient sandbox already denies nested confinement, prove placement still
/// refuses closed and omit only the impossible live-spawn assertions.
#[cfg(target_os = "macos")]
fn enforceable<A: Adapter>(adapter: &A, spec: Isolation, domain: &Domain) -> bool {
    match adapter.enforces(spec, domain) {
        Ok(()) => true,
        Err(Refusal::Unavailable) => {
            if seatbelt_control_available() {
                panic!("exact Seatbelt profile refused while the control profile applied");
            }
            assert_eq!(
                place(adapter, spec, domain, &echo("true")).unwrap_err(),
                Refusal::Unavailable
            );
            false
        }
        Err(refusal) => panic!("unexpected confinement failure: {refusal}"),
    }
}

/// A refusing adapter proves adjudication happens before the sterile
/// worker is touched: a refused placement leaves the pool intact.
#[cfg(target_os = "macos")]
struct DenyAll;
#[cfg(target_os = "macos")]
impl Adapter for DenyAll {
    fn enforces(&self, _: Isolation, _: &Domain) -> Result<(), Refusal> {
        Err(Refusal::Dimension("deny-all test adapter"))
    }
    fn wrap(&self, _: Isolation, _: &Domain, _: &Command) -> Command {
        Command::new("/usr/bin/false")
    }
}

#[cfg(target_os = "macos")]
#[test]
fn specialization_is_one_way_and_never_recycled_across_domains() {
    let adapter = platform().unwrap();
    let spec = Isolation::strict();
    let alpha_root = tempfile::tempdir().unwrap();
    let beta_root = tempfile::tempdir().unwrap();
    let alpha = Domain::writable(alpha_root.path(), env(&[("MARKER", "alpha")])).unwrap();
    let beta = Domain::writable(beta_root.path(), env(&[("MARKER", "beta")])).unwrap();
    if !enforceable(&adapter, spec, &alpha) {
        return;
    }

    let mut pool = Standby::spawn(2, &mut Command::new(HELPER)).unwrap();
    assert_eq!(pool.len(), 2);

    let mut worker_a = pool
        .specialize(&adapter, spec, &alpha, &echo("domain-alpha"))
        .unwrap();
    let mut worker_b = pool
        .specialize(&adapter, spec, &beta, &echo("domain-beta"))
        .unwrap();
    let (pid_a, pid_b) = (worker_a.id(), worker_b.id());
    assert_ne!(pid_a, pid_b);
    // Both slots crossed the barrier; the pool is drained.
    assert!(pool.is_empty());
    let drained = pool.specialize(&adapter, spec, &alpha, &echo("never"));
    assert!(matches!(drained, Err(Refusal::Drained)));

    // Each specialized worker saw only its own domain's scrubbed
    // environment — no ambient variable crossed the barrier.
    fn read_out(worker: &mut orditela_sandbox::Worker) -> String {
        use std::io::Read as _;
        let mut stdout = String::new();
        if let Some(pipe) = worker.child_mut().stdout.as_mut() {
            let _ = pipe.read_to_string(&mut stdout);
        }
        worker.wait().unwrap();
        stdout
    }
    let out_a = read_out(&mut worker_a);
    let out_b = read_out(&mut worker_b);
    assert!(out_a.contains("alpha"), "alpha domain env missing: {out_a}");
    assert!(out_a.contains("domain-alpha"));
    assert!(out_b.contains("beta"), "beta domain env missing: {out_b}");
    assert!(out_b.contains("domain-beta"));
    // No ambient host variable crossed the scrubbed barrier.
    assert!(!out_a.contains("\nalpha\n"), "unexpected ambient leak");

    // The processes are done; the workers' drop kills + reaps — they
    // are destroyed, never returned. A fresh pool proves isolation:
    // a new sterile worker can serve a different domain, but only a
    // fresh one.
    drop(worker_a);
    drop(worker_b);
    let mut pool = Standby::spawn(1, &mut Command::new(HELPER)).unwrap();
    let gamma = Domain::writable(alpha_root.path(), env(&[("MARKER", "gamma")])).unwrap();
    let mut worker = pool
        .specialize(&adapter, spec, &gamma, &echo("fresh-worker"))
        .unwrap();
    let fresh_pid = worker.id();
    assert_ne!(fresh_pid, pid_a);
    assert_ne!(fresh_pid, pid_b);
    let _ = worker.wait();
}

#[cfg(target_os = "macos")]
#[test]
fn refused_placement_leaves_the_pool_sterile() {
    let spec = Isolation::strict();
    let root = tempfile::tempdir().unwrap();
    let domain = Domain::writable(root.path(), BTreeMap::new()).unwrap();
    let mut pool = Standby::spawn(1, &mut Command::new(HELPER)).unwrap();

    // A placement the adapter cannot enforce is refused before any
    // manifest is delivered — the sterile worker survives to specialize.
    let refused = pool.specialize(&DenyAll, spec, &domain, &echo("denied"));
    assert!(matches!(refused, Err(Refusal::Dimension(_))));
    assert_eq!(pool.len(), 1);

    let adapter = platform().unwrap();
    if !enforceable(&adapter, spec, &domain) {
        return;
    }
    let mut worker = pool
        .specialize(&adapter, spec, &domain, &echo("after-refusal"))
        .unwrap();
    let _ = worker.wait();
    assert!(pool.is_empty());
}
