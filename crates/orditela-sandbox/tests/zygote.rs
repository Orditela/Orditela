//! Linux zygote confinement acceptance. The probe proves the kernel
//! primitives for real; when they hold, a confined child gets a fresh
//! `execve` image inside new user/mount/network namespaces under a
//! Landlock read-only root and a seccomp deny filter — and a
//! specialized standby worker crosses the barrier once, exits, and is
//! never returned to the pool. Where the running kernel cannot prove a
//! primitive the adapter must refuse, and the test asserts the refusal
//! is a real `Refusal`, never a degraded spawn.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::process::Command;

use orditela_sandbox::{Adapter, Domain, Isolation, Linux, Refusal, Standby, place};

const ZYGOTE: &str = env!("CARGO_BIN_EXE_orditela-zygote");
const HELPER: &str = env!("CARGO_BIN_EXE_orditela-standby");

fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

fn sh(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(script);
    command
}

fn adapter() -> Linux {
    Linux::at(ZYGOTE)
}

/// True when the live kernel proved every dimension of `spec`; the
/// live-confinement cases skip their spawn assertions — never their
/// refusal assertions — when it did not.
fn enforceable(spec: Isolation, domain: &Domain) -> bool {
    match adapter().enforces(spec, domain) {
        Ok(()) => true,
        Err(refusal @ Refusal::Dimension(_)) => {
            assert_eq!(
                place(&adapter(), spec, domain, &sh("true")).unwrap_err(),
                refusal
            );
            false
        }
        Err(refusal) => panic!("unexpected confinement failure: {refusal}"),
    }
}

/// The probe reports exactly which primitives the kernel enforced; the
/// adapter's adjudication must agree with the report and an absent
/// confiner must refuse as `Unavailable`.
#[test]
fn probe_reports_and_adapter_agrees() {
    let probe = Command::new(ZYGOTE)
        .arg("--probe")
        .output()
        .expect("probe runs");
    assert!(probe.status.success());
    let report = String::from_utf8(probe.stdout).unwrap();
    for stage in ["userns", "mountns", "netns", "landlock", "seccomp"] {
        assert!(
            report.contains(&format!("{stage}=")),
            "missing stage report: {report}"
        );
    }
    let all_ok = !report.contains("=fail");
    let strict = Isolation::strict();
    let domain = Domain::read_only();
    match (all_ok, adapter().enforces(strict, &domain)) {
        (true, Ok(())) => {}
        (false, Err(Refusal::Dimension(_))) => {}
        (probed, verdict) => {
            panic!("probe={probed} but enforces={verdict:?}: {report}")
        }
    }
    // No confiner binary at all: a hard unavailability refusal.
    let missing = Linux::at("/nonexistent/orditela-zygote");
    assert_eq!(
        missing.enforces(strict, &domain).unwrap_err(),
        Refusal::Unavailable
    );
    assert_eq!(
        place(&missing, strict, &domain, &sh("true")).unwrap_err(),
        Refusal::Unavailable
    );
}

/// A strictly confined child keeps the domain's env and its writable
/// root, but the filesystem is a read-only root: writing outside the
/// domain and reading beyond it fail, children cannot fork, and the
/// ambient environment never crossed.
#[test]
fn confined_child_is_isolated_for_real() {
    let spec = Isolation::strict();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("domain");
    std::fs::create_dir(&root).unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let display = root.display().to_string();
    let domain = Domain::writable(&root, env(&[("MARKER", "zygote")])).unwrap();
    if !enforceable(spec, &domain) {
        return;
    }

    // Domain env crosses; ambient env does not; the writable root takes
    // the write; /etc/passwd — outside every grant — cannot be read.
    let out = place(
        &adapter(),
        spec,
        &domain,
        &sh(&format!(
            "echo -n \"$MARKER\" > '{display}/proof'; \
             echo -n \"$HOME$PATH$WRITER_TOKEN\" > '{display}/env'; \
             cat /etc/passwd"
        )),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("proof")).unwrap(),
        "zygote"
    );
    assert_eq!(std::fs::read_to_string(root.join("env")).unwrap(), "");
    assert!(!out.status.success());

    // No fork, no child: a background job always needs a real fork —
    // the denied clone is fatal to the shell.
    let out = place(&adapter(), spec, &domain, &sh("/bin/true & wait"))
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(!out.status.success());

    // Writing outside the domain root is refused by the ruleset.
    let outside = tempfile::tempdir().unwrap();
    let stolen = outside.path().join("stolen");
    let out = place(
        &adapter(),
        spec,
        &domain,
        &sh(&format!("touch '{}'", stolen.display())),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(!out.status.success());
    assert!(!stolen.exists());
}

/// The specialization barrier on Linux: the standby worker `exec`s the
/// confiner which `execve`s the target — the running image becomes the
/// confined program under a fresh user namespace, proven by the worker
/// itself recording `/proc/self/exe` and its `userns` inode inside its
/// writable domain. The worker then exits on its own, the pool is
/// drained, and a second specialization is refused.
#[test]
fn specialization_is_one_way_with_fresh_image() {
    let spec = Isolation::strict();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("domain");
    std::fs::create_dir(&root).unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let display = root.display().to_string();
    let domain = Domain::writable(&root, env(&[("MARKER", "specialized")])).unwrap();
    if !enforceable(spec, &domain) {
        return;
    }
    let adapter = adapter();
    let host_userns = std::fs::read_link("/proc/self/ns/user").unwrap();

    let mut pool = Standby::spawn(1, &mut Command::new(HELPER)).unwrap();
    let mut worker = pool
        .specialize(
            &adapter,
            spec,
            &domain,
            &sh(&format!(
                "readlink /proc/self/exe > '{display}/exe'; \
                 readlink /proc/self/ns/user > '{display}/userns'; \
                 echo \"$MARKER\""
            )),
        )
        .unwrap();
    let pid = worker.id();
    assert!(pool.is_empty(), "the slot crossed the barrier permanently");

    let status = worker.wait().unwrap();
    assert!(status.success(), "specialized worker must exit on its own");

    // Image identity: pid `pid` now runs the confined program — a fresh
    // execve, not the standby helper or the confiner.
    let exe = std::fs::read_to_string(root.join("exe")).unwrap();
    let exe = exe.trim();
    assert!(!exe.ends_with("orditela-standby"), "{exe}");
    assert!(!exe.ends_with("orditela-zygote"), "{exe}");
    assert!(exe.ends_with("sh") || exe.ends_with("dash"), "{exe}");

    // A fresh user namespace, distinct from the host's — the
    // specialization crossed a real privilege barrier.
    let userns = std::fs::read_to_string(root.join("userns")).unwrap();
    assert_ne!(userns.trim(), host_userns.to_string_lossy().trim());
    let _ = pid;

    // The pool never gets the specialized worker back.
    let refilled = pool.specialize(&adapter, spec, &domain, &sh("true"));
    assert!(matches!(refilled, Err(Refusal::Drained)));
}
