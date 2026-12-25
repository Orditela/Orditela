//! Fail-closed confinement and per-role isolation domains. The real
//! macOS Seatbelt spawn proofs run only on macOS; the refusal paths and
//! domain registry run everywhere.

use std::collections::BTreeMap;
use std::process::Command;

use orditela_sandbox::{Adapter, Domain, Isolation, Refusal, Registry, Seatbelt, place};

fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[cfg(target_os = "macos")]
fn sh(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(script);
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
fn enforceable(adapter: &Seatbelt, spec: Isolation, domain: &Domain) -> bool {
    match adapter.enforces(spec, domain) {
        Ok(()) => true,
        Err(Refusal::Unavailable) => {
            if seatbelt_control_available() {
                panic!("exact Seatbelt profile refused while the control profile applied");
            }
            assert_eq!(
                place(adapter, spec, domain, &sh("true")).unwrap_err(),
                Refusal::Unavailable
            );
            false
        }
        Err(refusal) => panic!("unexpected confinement failure: {refusal}"),
    }
}

/// A declared isolation that cannot be enforced refuses the start —
/// missing primitive, rejected profile, an unenforceable dimension, an
/// unusable domain — never a degraded spawn.
#[test]
fn placement_fails_closed_when_isolation_cannot_hold() {
    let domain = Domain::read_only();
    let spec = Isolation::strict();

    // The confinement primitive is absent: refuse before any child.
    let missing = Seatbelt::at("/nonexistent/sandbox-exec");
    assert_eq!(
        place(&missing, spec, &domain, &Command::new("/usr/bin/true")).unwrap_err(),
        Refusal::Unavailable
    );

    // A profile the primitive rejects refuses the same way.
    struct BadProfile;
    impl Adapter for BadProfile {
        fn enforces(&self, _: Isolation, _: &Domain) -> Result<(), Refusal> {
            Err(Refusal::Unavailable)
        }
        fn wrap(&self, _: Isolation, _: &Domain, command: &Command) -> Command {
            Command::new(command.get_program())
        }
    }
    assert_eq!(
        place(&BadProfile, spec, &domain, &Command::new("/usr/bin/true")).unwrap_err(),
        Refusal::Unavailable
    );

    // A declared dimension the adapter cannot enforce refuses the start.
    struct NoNet;
    impl Adapter for NoNet {
        fn enforces(&self, spec: Isolation, _: &Domain) -> Result<(), Refusal> {
            if spec.net_deny {
                Err(Refusal::Dimension("net"))
            } else {
                Ok(())
            }
        }
        fn wrap(&self, _: Isolation, _: &Domain, command: &Command) -> Command {
            Command::new(command.get_program())
        }
    }
    assert_eq!(
        place(&NoNet, spec, &domain, &Command::new("/usr/bin/true")).unwrap_err(),
        Refusal::Dimension("net")
    );

    // An unusable writable root cannot form a domain at all.
    assert_eq!(
        Domain::writable("/nonexistent/root", BTreeMap::new()).unwrap_err(),
        Refusal::Domain
    );
}

/// Two participants of one project with different authority never share
/// a writable domain or its credential environment — and a released
/// claim is never reassigned.
#[test]
fn writable_domain_has_exactly_one_owner() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    std::fs::create_dir(&root).unwrap();

    let mut registry = Registry::new();
    let writer_env = env(&[("WRITER_TOKEN", "s3cr3t"), ("PATH", "/usr/bin:/bin")]);
    registry
        .claim("ws", "ivy", &root, writer_env.clone())
        .unwrap();

    // The read-only reviewer cannot claim the writer's writable domain.
    assert_eq!(
        registry
            .claim("ws", "blair", &root, BTreeMap::new())
            .unwrap_err(),
        Refusal::SharedDomain
    );

    // Even after release, the domain is never reassigned to another
    // participant; the owner may re-claim it.
    assert!(!registry.release("ws", "blair"));
    assert!(registry.release("ws", "ivy"));
    assert_eq!(
        registry
            .claim("ws", "blair", &root, BTreeMap::new())
            .unwrap_err(),
        Refusal::SharedDomain
    );
    registry.claim("ws", "ivy", &root, writer_env).unwrap();

    // A read-only domain carries no writable root and no credentials.
    let reviewer = Domain::read_only();
    assert!(reviewer.writable_root().is_none());
    assert!(!reviewer.env().contains_key("WRITER_TOKEN"));
}

/// Real macOS Seatbelt confinement: the writer's confined child writes
/// only inside its own domain and sees only its own credentials; the
/// reviewer's confined child can neither write to the writer's root nor
/// read the writer's token, and cannot spawn children or reach the
/// network.
#[cfg(target_os = "macos")]
#[test]
fn confined_roles_are_enforced_by_the_os() {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};

    const PROBE: &str = "ORDITELA_SEATBELT_CONNECT_PROBE";
    const TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    const DENIED: i32 = 73;
    if std::env::var_os(PROBE).is_some() {
        let error = TcpStream::connect(TARGET).unwrap_err();
        eprintln!("confined loopback connect: {error}");
        assert!(matches!(
            error.raw_os_error(),
            Some(libc::EPERM | libc::EACCES)
        ));
        // A normal libtest exit (including zero matched tests) is not proof.
        std::process::exit(DENIED);
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let display = root.display().to_string();

    let mut registry = Registry::new();
    let writer = registry
        .claim(
            "ws",
            "ivy",
            &root,
            env(&[("WRITER_TOKEN", "s3cr3t"), (PROBE, "1")]),
        )
        .unwrap();
    let reviewer = Domain::read_only();
    let adapter = orditela_sandbox::platform().unwrap();
    // Child processes are allowed here so a shell can drive the probes;
    // every other declared dimension is fully enforced.
    let spec = Isolation {
        no_children: false,
        ..Isolation::strict()
    };
    if !enforceable(&adapter, spec, &writer) {
        return;
    }

    // The writer's confined child writes inside its domain and sees its
    // credential — and only its declared environment.
    let out = place(
        &adapter,
        spec,
        &writer,
        &sh(&format!(
            "printenv WRITER_TOKEN; printenv | grep -c '^HOME='; touch \"{display}/proof\""
        )),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("s3cr3t"), "{stdout}");
    assert_eq!(stdout.lines().nth(1).map(str::trim), Some("0"));
    assert!(root.join("proof").is_file());

    // The reviewer's confined child cannot write to the writer's root.
    let out = place(
        &adapter,
        spec,
        &reviewer,
        &sh(&format!("touch \"{display}/stolen\"")),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(!out.status.success());
    assert!(!root.join("stolen").exists());

    // Its environment is scrubbed: the writer's credential does not exist.
    let out = place(
        &adapter,
        spec,
        &reviewer,
        &Command::new("/usr/bin/printenv"),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("WRITER_TOKEN"), "{stdout}");

    // Declared child-process isolation under the strict spec: the
    // confined worker itself runs (a shell builtin works) but cannot
    // fork a child of its own.
    let out = place(&adapter, Isolation::strict(), &writer, &sh("echo alive"))
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(out.status.success());
    let out = place(
        &adapter,
        Isolation::strict(),
        &writer,
        &sh("/usr/bin/true; /usr/bin/true"),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(!out.status.success());

    // Port zero needs neither a listener nor DNS. Reject a parent environment
    // that already denies the operation irrespective of the worker's profile.
    let control = TcpStream::connect(TARGET).unwrap_err();
    eprintln!("unconfined loopback connect: {control}");
    assert!(matches!(
        control.raw_os_error(),
        Some(libc::ECONNREFUSED | libc::EINVAL | libc::EADDRNOTAVAIL)
    ));
    let mut probe = Command::new(std::env::current_exe().unwrap());
    probe.args([
        "--exact",
        "confined_roles_are_enforced_by_the_os",
        "--nocapture",
    ]);
    let out = place(&adapter, spec, &writer, &probe)
        .unwrap()
        .wait_with_output()
        .unwrap();
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(DENIED));
}
