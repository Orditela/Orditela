//! End-to-end coverage of the App Shell: manifest admission, the
//! trace/redaction/steer/ceiling stack, the ADP inspection socket,
//! deterministic replay, and reproducible bundle packaging.
use std::convert::Infallible;

use orditela_core::{Disposition, Effect, EffectHandler, EffectKind, Next, Perform, Receipt};
use orditela_shell::{
    Bundle, CapManifest, Control, Decision, Leak, MemSuspension, Outcome, Session, Verdict,
};

fn manifest(handlers: &str, ceiling: u64) -> CapManifest {
    let mut text = String::from("CAPMANIFEST 1\nNAME 617070\n");
    for handler in handlers.split(',') {
        if !handler.is_empty() {
            text.push_str(&format!("HANDLER {}\n", hex(handler.as_bytes())));
        }
    }
    text.push_str(&format!("CEILING {ceiling}\nFLOOR 0 0 0 0\n"));
    CapManifest::parse(&text).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The terminal executor every test perform ends at: settles with the
/// payload's `ok:` echo.
struct Settle;

impl EffectHandler<Vec<u8>, Vec<u8>> for Settle {
    type Error = Infallible;

    fn handle(
        &mut self,
        perform: &Perform<Vec<u8>>,
        _next: Next<'_, Vec<u8>, Vec<u8>, Self::Error>,
    ) -> Result<Disposition<Vec<u8>>, Self::Error> {
        Ok(Disposition::Dispatched(Effect::Settled(Receipt {
            id: perform.id.clone(),
            outcome: [b"ok:".as_slice(), &perform.payload].concat(),
        })))
    }
}

fn perform(
    session: &mut Session,
    run: i64,
    kind: EffectKind,
    payload: &[u8],
) -> Disposition<Vec<u8>> {
    let mut suspensions = MemSuspension::<Infallible>::default();
    let mut terminal = Settle;
    let mut middleware = [];
    let request = orditela_shell::Request {
        run,
        attempt: 1,
        kind,
        payload: payload.to_vec(),
    };
    session
        .perform(&request, &mut middleware, &mut terminal, &mut suspensions)
        .unwrap()
}

#[test]
fn manifest_round_trip_and_refusals() {
    let manifest = manifest("echo,audit", 66);
    let rendered = manifest.render();
    let parsed = CapManifest::parse(&rendered).unwrap();
    assert_eq!(parsed, manifest);
    assert_eq!(parsed.name, "app");
    assert_eq!(parsed.ceiling, 66);
    assert!(parsed.handler_allowed("echo"));
    assert!(parsed.handler_allowed("audit"));
    assert!(!parsed.handler_allowed("rogue"));

    assert_eq!(
        CapManifest::parse("CAPMANIFEST 2\n")
            .unwrap_err()
            .to_string(),
        "the manifest schema is newer than this parser"
    );
    assert!(CapManifest::parse("CAPMANIFEST 1\nNAME 617070\nCEILING 0\n").is_err());
    // A ceiling claiming bits beyond the known kind set is escalation.
    assert_eq!(
        CapManifest::parse("CAPMANIFEST 1\nNAME 617070\nCEILING 128\n")
            .unwrap_err()
            .to_string(),
        "the manifest claims an unpermitted binding"
    );
    assert!(CapManifest::parse("CAPMANIFEST 1\nNAME 617070\nCEILING 1\nJUNK x\n").is_err());
}

#[test]
fn performs_record_causal_w3c_trace() {
    let mut session = Session::admit(manifest("", 127), 8);
    let first = perform(&mut session, 1, EffectKind::CallTool, b"ping");
    let second = perform(&mut session, 1, EffectKind::EmitMetric, b"tick");
    assert!(matches!(first, Disposition::Dispatched(Effect::Settled(_))));
    assert!(matches!(
        second,
        Disposition::Dispatched(Effect::Settled(_))
    ));

    let shared = session.shared();
    let spans = shared.spans.lock().unwrap();
    let spans = spans.spans();
    // run-root + two effect spans.
    assert_eq!(spans.len(), 3);
    let (root, one, two) = (&spans[0], &spans[1], &spans[2]);
    assert_eq!(root.name, "run-root");
    // Same trace, distinct spans, causal parent links into the root.
    assert_eq!(one.context.trace, two.context.trace);
    assert_eq!(one.parent, Some(root.context.span));
    assert_eq!(two.parent, Some(root.context.span));
    assert_eq!(one.outcome, Outcome::Dispatched);
    assert_eq!(two.outcome, Outcome::Dispatched);
    // The traceparent is a real W3C context: 00-<32hex>-<16hex>-01.
    let traceparent = one.context.traceparent();
    let parts: Vec<&str> = traceparent.split('-').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[1].len(), 32);
    assert_eq!(parts[2].len(), 16);
}

#[test]
fn ceiling_denies_before_dispatch() {
    // The mount would answer — the manifest ceiling refuses first.
    let mut session = Session::admit(manifest("", EffectKind::CallTool.bit()), 8);
    let denied = perform(&mut session, 1, EffectKind::EmitMetric, b"tick");
    assert!(matches!(denied, Disposition::Denied));
    let shared = session.shared();
    let spans = shared.spans.lock().unwrap();
    assert_eq!(spans.spans()[1].outcome, Outcome::Denied);
}

#[test]
fn steer_parks_then_resumes_or_denies() {
    let mut session = Session::admit(manifest("", EffectKind::CallTool.bit()), 8);
    let shared = session.shared();
    shared.steer.arm();

    let thread = std::thread::spawn(move || {
        let mut suspensions = MemSuspension::<Infallible>::default();
        let mut terminal = Settle;
        let mut middleware = [];
        let outcome = session
            .perform(
                &orditela_shell::Request {
                    run: 1,
                    attempt: 1,
                    kind: EffectKind::CallTool,
                    payload: b"ping".to_vec(),
                },
                &mut middleware,
                &mut terminal,
                &mut suspensions,
            )
            .unwrap();
        (outcome, session.shared())
    });

    // Wait until the perform is observed parked at the steer point.
    let key = loop {
        let parked = shared.steer.parked();
        if let Some(key) = parked.into_iter().next() {
            break key;
        }
        std::thread::yield_now();
    };
    shared.steer.decide(&key, Decision::Deny);
    let (outcome, _) = thread.join().unwrap();
    assert!(matches!(outcome, Disposition::Denied));

    // A resumed effect settles through the terminal.
    let mut session = Session::admit(manifest("", EffectKind::CallTool.bit()), 8);
    let shared = session.shared();
    shared.steer.arm();
    let thread = std::thread::spawn(move || {
        let mut suspensions = MemSuspension::<Infallible>::default();
        let mut terminal = Settle;
        let mut middleware = [];
        session
            .perform(
                &orditela_shell::Request {
                    run: 1,
                    attempt: 1,
                    kind: EffectKind::CallTool,
                    payload: b"ping".to_vec(),
                },
                &mut middleware,
                &mut terminal,
                &mut suspensions,
            )
            .unwrap()
    });
    let key = loop {
        let parked = shared.steer.parked();
        if let Some(key) = parked.into_iter().next() {
            break key;
        }
        std::thread::yield_now();
    };
    shared.steer.decide(&key, Decision::Resume);
    let outcome = thread.join().unwrap();
    assert!(matches!(
        outcome,
        Disposition::Dispatched(Effect::Settled(_))
    ));
    // Disarm lets later performs flow straight through.
    shared.steer.disarm();
}

#[test]
fn replay_recovers_settled_effects() {
    let mut session = Session::admit(manifest("", 127), 8);
    perform(&mut session, 7, EffectKind::CallTool, b"ping");
    perform(&mut session, 7, EffectKind::EmitMetric, b"tick");
    let shared = session.shared();
    let trace = shared.spans.lock().unwrap().trace();
    assert_eq!(trace.len(), 2);
    for (id, effect) in &trace {
        assert_eq!(id.domain, "app");
        assert_eq!(id.run, 7);
        let Effect::Settled(receipt) = effect else {
            panic!("expected settled effect");
        };
        assert!(receipt.outcome.starts_with(b"ok:"));
    }
}

#[test]
fn control_and_data_planes_stay_separate() {
    let mut session = Session::admit(manifest("", 127), 8);
    perform(&mut session, 1, EffectKind::CallTool, b"ping");
    let shared = session.shared();
    let mut planes = shared.planes.lock().unwrap();
    // Data plane carries span records; control FIFO carries lifecycle.
    let mut span_items = 0;
    while let orditela_core::Poll::Item(_) = planes.poll(&"app".to_owned()) {
        span_items += 1;
    }
    assert!(span_items >= 2); // open + close records
    let mut controls = Vec::new();
    while let Some((domain, control)) = planes.next_control() {
        assert_eq!(domain, "app");
        controls.push(control);
    }
    assert!(matches!(controls[0], Control::Performed(_)));
    assert!(matches!(controls[1], Control::Resolved(_)));
}

#[test]
fn bundle_packaging_is_reproducible_and_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("supervisor"), b"supervisor-bytes").unwrap();
    std::fs::create_dir(root.join("brokers")).unwrap();
    std::fs::write(root.join("brokers/kv"), b"broker-bytes").unwrap();

    let first = Bundle::assemble(root).unwrap();
    let second = Bundle::assemble(root).unwrap();
    assert_eq!(first, second); // sorted paths + digests reproduce
    Bundle::write_index(root, &first).unwrap();
    assert_eq!(Bundle::verify(root), Verdict::Verified);

    // Tamper: the digests catch a modified file and an added file.
    std::fs::write(root.join("supervisor"), b"tampered").unwrap();
    std::fs::write(root.join("extra"), b"unlisted").unwrap();
    let Verdict::Tampered(paths) = Bundle::verify(root) else {
        panic!("expected tamper report");
    };
    assert!(paths.contains(&"supervisor".to_owned()));
    assert!(paths.contains(&"extra".to_owned()));
}

#[test]
fn bundle_scan_refuses_private_material() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("clean"), b"all public").unwrap();
    std::fs::write(
        root.join("leaky"),
        b"EXAMPLE_KEY=<redacted>\npath=/Users/\n",
    )
    .unwrap();
    let leaks: Vec<Leak> = Bundle::scan_private(root).unwrap();
    let categories: Vec<&str> = leaks.iter().map(|leak| leak.category).collect();
    assert!(categories.contains(&"credential"));
    assert!(categories.contains(&"home-path"));
    assert!(leaks.iter().all(|leak| leak.file == "leaky"));
    assert!(
        Bundle::scan_private(dir.path())
            .unwrap()
            .iter()
            .all(|leak| leak.file != "clean")
    );
}

#[cfg(any(unix, windows))]
mod adp {
    use super::*;
    use orditela_core::{Rights, Supervision};
    use orditela_shell::AdpServer;
    #[cfg(windows)]
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    #[cfg(unix)]
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    struct Client<S> {
        reader: BufReader<S>,
        writer: S,
    }

    #[cfg(unix)]
    impl Client<UnixStream> {
        fn connect(path: &Path) -> Self {
            let stream = UnixStream::connect(path).unwrap();
            Client {
                reader: BufReader::new(stream.try_clone().unwrap()),
                writer: stream,
            }
        }
    }

    #[cfg(windows)]
    impl Client<File> {
        /// Open the public `\\.\pipe\` endpoint the relay owns. The
        /// relay binds the first instance moments after it spawns, so
        /// a not-yet-bound name is retried instead of failing.
        fn connect(path: &Path) -> Self {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let stream = loop {
                match OpenOptions::new().read(true).write(true).open(path) {
                    Ok(stream) => break stream,
                    Err(error) => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "connect {}: {error}",
                            path.display()
                        );
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            };
            Client {
                reader: BufReader::new(stream.try_clone().unwrap()),
                writer: stream,
            }
        }
    }

    impl<S: Read + Write> Client<S> {
        fn ask(&mut self, command: &str) -> Vec<String> {
            self.writer.write_all(command.as_bytes()).unwrap();
            self.writer.write_all(b"\n").unwrap();
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                self.reader.read_line(&mut line).unwrap();
                let line = line.trim_end().to_owned();
                if line == "END" {
                    break;
                }
                let single = line.starts_with("WELCOME")
                    || line == "OK"
                    || line.starts_with("REFUSE")
                    || line.starts_with("ERR");
                lines.push(line);
                // HELLO/OK replies are single-line.
                if single {
                    break;
                }
            }
            lines
        }
    }

    #[cfg(unix)]
    fn unix_socket_transport_available() -> bool {
        fn probe(socket: &Path) -> bool {
            match UnixListener::bind(socket) {
                Ok(_) => true,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => false,
                Err(error) => panic!("unexpected ADP transport probe failure: {error}"),
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("probe.sock");
        if socket.as_os_str().as_encoded_bytes().len() < 96 {
            return probe(&socket);
        }

        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..100 {
            let ordinal = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let scratch = PathBuf::from(format!(
                ".orditela-adp-probe-{}-{ordinal}",
                std::process::id()
            ));
            match std::fs::create_dir(&scratch) {
                Ok(()) => {
                    let socket = scratch.join("probe.sock");
                    let available = probe(&socket);
                    let _ = std::fs::remove_file(&socket);
                    let _ = std::fs::remove_dir(&scratch);
                    return available;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return false,
                Err(error) => panic!("unexpected ADP transport probe failure: {error}"),
            }
        }
        panic!("failed to allocate an ADP transport probe directory")
    }

    #[test]
    fn adp_serves_tree_trace_steer_replay() {
        #[cfg(unix)]
        if !unix_socket_transport_available() {
            return;
        }
        #[cfg(unix)]
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let socket = {
            let socket = dir.path().join("adp.sock");
            // Unix socket paths are short on every POSIX host. A deeply
            // nested test TMPDIR must not make the transport unrepresentable;
            // use a process-unique relative socket inside the test cwd instead.
            if socket.as_os_str().as_encoded_bytes().len() < 96 {
                socket
            } else {
                PathBuf::from(format!("orditela-adp-{}.sock", std::process::id()))
            }
        };
        #[cfg(windows)]
        let socket = PathBuf::from(format!(r"\\.\pipe\orditela-adp-{}", std::process::id()));
        let mut session = Session::admit(
            manifest(
                "",
                EffectKind::CallTool.bit() | EffectKind::EmitMetric.bit(),
            ),
            8,
        );
        #[cfg(unix)]
        let server = AdpServer::start(&socket, session.shared()).unwrap();
        #[cfg(windows)]
        let server = AdpServer::start_with_relay(
            &socket,
            session.shared(),
            std::path::Path::new(env!("CARGO_BIN_EXE_orditela-adp-relay")),
        )
        .unwrap();
        let mut client = Client::connect(&socket);
        assert_eq!(client.ask("HELLO 1"), vec!["WELCOME 1"]);
        // Version mismatch refuses.
        assert_eq!(client.ask("HELLO 9"), vec!["REFUSE version"]);

        // Admit a root and a child frame so the tree has rows.
        let (root, child) = session.with_tree(|tree| {
            let root = tree
                .spawn_root(Supervision::OneForOne, Rights::ALL)
                .unwrap();
            let child = tree
                .spawn(root, Supervision::Temporary, Rights(0x3))
                .unwrap();
            (root, child)
        });

        perform(&mut session, 3, EffectKind::CallTool, b"ping");

        // TREE: the live execution-tree projection.
        let tree = client.ask("TREE");
        assert_eq!(tree.len(), 2);
        let root_row: Vec<&str> = tree[0].split(' ').collect();
        let child_row: Vec<&str> = tree[1].split(' ').collect();
        assert_eq!(root_row[0], "FRAME");
        assert_eq!(root_row[1], root.to_string());
        assert_eq!(root_row[2], "-"); // no supervising parent
        assert_eq!(root_row[3], "active");
        assert_eq!(child_row[1], child.to_string());
        assert_eq!(child_row[2], root.to_string());

        // TRACE: causal span backlog with W3C parents — the run root
        // plus the closed effect span.
        let spans = client.ask("TRACE 0");
        assert_eq!(spans.len(), 2);
        assert!(spans[0].starts_with("SPAN 1 00-"));
        // The effect span's parentSpanId names the run root's span id.
        let root_span_id = spans[0]
            .split(' ')
            .nth(2)
            .unwrap()
            .split('-')
            .nth(2)
            .unwrap();
        assert_eq!(spans[1].split(' ').nth(3).unwrap(), root_span_id);
        // Reattach cursor: TRACE past the last seq returns nothing.
        assert!(client.ask("TRACE 2").is_empty());

        // REPLAY: the deterministic effect trace.
        let replay = client.ask("REPLAY");
        assert_eq!(replay.len(), 1);
        let parts: Vec<&str> = replay[0].split(' ').collect();
        assert_eq!(parts[0], "EFFECT");
        assert_eq!(parts[2], "3"); // run id
        assert_eq!(parts[5], "settled");
        assert_eq!(
            String::from_utf8(
                (0..parts[6].len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&parts[6][i..i + 2], 16).unwrap())
                    .collect::<Vec<u8>>()
            )
            .unwrap(),
            "ok:ping"
        );

        // STEER: arm parks a subsequent perform; LIST shows it; a
        // RESUME decision releases it.
        assert_eq!(client.ask("STEER ARM"), vec!["OK"]);
        let shared = session.shared();
        let thread = std::thread::spawn(move || {
            let mut session = session;
            let mut suspensions = MemSuspension::<Infallible>::default();
            let mut terminal = Settle;
            let mut middleware = [];
            session
                .perform(
                    &orditela_shell::Request {
                        run: 3,
                        attempt: 1,
                        kind: EffectKind::EmitMetric,
                        payload: b"tick".to_vec(),
                    },
                    &mut middleware,
                    &mut terminal,
                    &mut suspensions,
                )
                .unwrap()
        });
        let key = loop {
            let parked = client.ask("STEER LIST");
            if let Some(line) = parked.iter().find(|line| line.starts_with("PARKED ")) {
                break line.strip_prefix("PARKED ").unwrap().to_owned();
            }
            std::thread::yield_now();
        };
        assert_eq!(client.ask(&format!("STEER {key} RESUME")), vec!["OK"]);
        let outcome = thread.join().unwrap();
        assert!(matches!(
            outcome,
            Disposition::Dispatched(Effect::Settled(_))
        ));
        assert!(shared.spans.lock().unwrap().spans().len() >= 3);

        assert_eq!(client.ask("QUIT"), Vec::<String>::new());
        drop(server);
    }
}

#[cfg(target_os = "macos")]
fn target_binary(name: &str) -> std::path::PathBuf {
    // Cargo may isolate test executables under build/<package>/<hash>/out.
    std::path::Path::new(env!("CARGO_BIN_EXE_orditela-adp-relay")).with_file_name(name)
}

#[cfg(target_os = "macos")]
fn seatbelt_control_available() -> bool {
    std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(deny default)(allow mach*)(allow sysctl*)(allow ipc*)(allow signal)(allow file-read*)(allow file-write*)(allow process*)(allow network*)")
        .arg("/usr/bin/true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// True only when this host can apply the exact memory-governed Seatbelt
/// profile. Where an ambient sandbox already denies nested confinement,
/// prove placement still refuses closed and omit impossible live assertions.
#[cfg(target_os = "macos")]
fn memory_enforceable<A: orditela_sandbox::Adapter>(
    adapter: &A,
    soft_cap_bytes: u64,
    hard_cap_bytes: u64,
) -> bool {
    use orditela_sandbox::{Domain, Isolation, Refusal, ResourceLimits};

    let spec = Isolation {
        resources: ResourceLimits {
            memory_soft_cap_bytes: Some(soft_cap_bytes),
            memory_hard_cap_bytes: Some(hard_cap_bytes),
            ..ResourceLimits::NONE
        },
        ..Isolation::default()
    };
    let domain = Domain::read_only();
    match adapter.enforces(spec, &domain) {
        Ok(()) => true,
        Err(Refusal::Unavailable) => {
            if seatbelt_control_available() {
                panic!("exact Seatbelt profile refused while the control profile applied");
            }
            let command = std::process::Command::new("/usr/bin/true");
            assert_eq!(
                orditela_sandbox::place(adapter, spec, &domain, &command).unwrap_err(),
                Refusal::Unavailable
            );
            false
        }
        Err(refusal) => panic!("unexpected memory confinement failure: {refusal}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn dynamic_memory_governor_recaps_and_evicts_only_the_runaway_tree() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use orditela_core::{MemoryHysteresis, ReclaimPolicy, os_memory_reserve_bytes};
    use orditela_sandbox::{HostMemoryProbe, Seatbelt};
    use orditela_shell::{MemoryGovernor, ProcessMemoryContract};

    let guard = target_binary("orditela-darwin-guard");
    let stress = target_binary("orditela-memory-stress");
    assert!(guard.is_file(), "Darwin guard helper was not built");
    assert!(stress.is_file(), "memory stress helper was not built");
    let adapter = Seatbelt::at("/usr/bin/sandbox-exec").with_guard(guard);
    let host = adapter.host_memory_status().unwrap();
    if !memory_enforceable(&adapter, 64 * 1024 * 1024, 96 * 1024 * 1024) {
        return;
    }

    let session = Session::admit(manifest("", 127), 8);
    let shared = session.shared();
    let hysteresis = MemoryHysteresis {
        band_milli: 0,
        throttle_windows: 1,
        yield_windows: 2,
        evict_windows: 3,
        release_windows: 1,
    };
    let mut governor = MemoryGovernor::with_hysteresis(
        adapter,
        shared.clone(),
        Duration::from_millis(25),
        hysteresis,
    );
    // Keep the exact real host measurement, then charge a declarative headroom
    // that leaves a deterministic 96 MiB pool for the two managed workloads.
    let desired_pool = 96 * 1024 * 1024;
    let reserve = os_memory_reserve_bytes(host.physical_total_bytes);
    let charged = host
        .physical_total_bytes
        .saturating_sub(reserve)
        .saturating_sub(desired_pool)
        .saturating_sub(host.swap_used_bytes);
    governor.set_host_headroom_bytes(charged);

    let contract = |weight| ProcessMemoryContract {
        priority_weight: weight,
        min_floor_bytes: 0,
        soft_cap_bytes: 64 * 1024 * 1024,
        hard_cap_bytes: 96 * 1024 * 1024,
        reclaim_policy: ReclaimPolicy::YieldThenEvict,
    };
    let mut runaway = Command::new(&stress);
    runaway.args(["80", "0", "0"]);
    let _output1 = governor
        .admit_process(1, contract(1), &runaway)
        .unwrap()
        .drain();
    let mut normal = Command::new(&stress);
    normal.args(["8", "0", "0"]);
    let _output2 = governor
        .admit_process(2, contract(4), &normal)
        .unwrap()
        .drain();

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut saw_exceeded = false;
    while Instant::now() < deadline && !saw_exceeded {
        governor.control_cycle().unwrap();
        saw_exceeded = shared
            .spans
            .lock()
            .unwrap()
            .spans()
            .iter()
            .any(|span| span.name == "ResourceBudgetExceeded");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_exceeded,
        "runaway tree did not exceed its dynamic budget"
    );
    assert!(
        !governor.process_alive(1).unwrap(),
        "runaway tree survived eviction"
    );
    assert!(
        governor.process_alive(2).unwrap(),
        "normal low-memory tree was killed"
    );

    let spans = shared.spans.lock().unwrap();
    let spans = spans.spans();
    let budget_frames: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "MemoryBudgetUpdated")
        .map(|span| span.attributes["memory.frame"].clone())
        .collect();
    assert!(budget_frames.iter().any(|frame| frame == "1"));
    assert!(budget_frames.iter().any(|frame| frame == "2"));
    let exceeded: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "ResourceBudgetExceeded")
        .collect();
    assert!(
        exceeded
            .iter()
            .any(|span| span.attributes["memory.frame"] == "1")
    );
    assert!(
        !exceeded
            .iter()
            .any(|span| span.attributes["memory.frame"] == "2")
    );
    assert!(
        spans
            .iter()
            .any(|span| span.name == "MemoryPressureAction"
                && span.attributes["memory.frame"] == "1"),
        "runaway escalation did not produce a memory-pressure action event"
    );
    for span in spans.iter().filter(|span| span.name.starts_with("Memory")) {
        for (key, value) in &span.attributes {
            assert!(!value.contains('/'), "memory event leaked a path at {key}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn memory_governor_returns_workload_output_independent_of_control() {
    use std::io::Read as _;
    use std::process::Command;
    use std::time::Duration;

    use orditela_core::ReclaimPolicy;
    use orditela_sandbox::Seatbelt;
    use orditela_shell::{MemoryGovernor, ProcessMemoryContract};

    let adapter =
        Seatbelt::at("/usr/bin/sandbox-exec").with_guard(target_binary("orditela-darwin-guard"));
    if !memory_enforceable(&adapter, 64 * 1024 * 1024, 128 * 1024 * 1024) {
        return;
    }
    let session = Session::admit(manifest("", 127), 2);
    let mut governor = MemoryGovernor::new(adapter, session.shared(), Duration::from_millis(25));
    let contract = ProcessMemoryContract {
        priority_weight: 1,
        min_floor_bytes: 0,
        soft_cap_bytes: 64 * 1024 * 1024,
        hard_cap_bytes: 128 * 1024 * 1024,
        reclaim_policy: ReclaimPolicy::YieldThenEvict,
    };
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf workload-out; printf workload-err >&2"]);
    let output = governor.admit_process(7, contract, &command).unwrap();
    let mut stdout = String::new();
    let mut stderr = String::new();
    output.stdout.unwrap().read_to_string(&mut stdout).unwrap();
    output.stderr.unwrap().read_to_string(&mut stderr).unwrap();
    assert_eq!(stdout, "workload-out");
    assert_eq!(stderr, "workload-err");
}
