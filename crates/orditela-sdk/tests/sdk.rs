//! SDK coverage: manifest-checked mounts, the routed perform path,
//! the orditela-bridge wire protocol, and the Go SDK end-to-end run.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};

use orditela_core::{Disposition, Effect, EffectKind};
use orditela_sdk::{Answer, App, Fault, MountRefusal, kind_tag};
use orditela_shell::CapManifest;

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

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn settled(disposition: Disposition<Vec<u8>>) -> Vec<u8> {
    let Disposition::Dispatched(Effect::Settled(receipt)) = disposition else {
        panic!("expected a settled effect, got {disposition:?}");
    };
    receipt.outcome
}

#[test]
fn mount_requires_manifest_permission() {
    let mut app = App::<std::io::Error>::admit(manifest("echo", 127), 8);
    assert_eq!(
        app.mount("rogue", EffectKind::CallTool.bit(), |_| {
            Ok(Answer::Settle(b"bad".to_vec()))
        }),
        Err(MountRefusal::NotPermitted)
    );
    assert_eq!(
        app.mount("echo", 0, |_| { Ok(Answer::Settle(vec![])) }),
        Err(MountRefusal::EmptyMask)
    );
    app.mount("echo", EffectKind::CallTool.bit(), |_| {
        Ok(Answer::Settle(b"ok".to_vec()))
    })
    .unwrap();
    assert_eq!(app.mounts(), vec![("echo", EffectKind::CallTool.bit())]);
}

#[test]
fn perform_routes_to_mounted_handler() {
    let ceiling = EffectKind::CallTool.bit() | EffectKind::EmitMetric.bit();
    let mut app = App::<std::io::Error>::admit(manifest("echo", ceiling), 8);
    app.mount("echo", EffectKind::CallTool.bit(), |perform| {
        assert_eq!(perform.id.domain, "app");
        assert_eq!(perform.id.run, 5);
        Ok(Answer::Settle(
            [b"pong:".as_slice(), &perform.payload].concat(),
        ))
    })
    .unwrap();

    let outcome = app
        .perform(5, 1, EffectKind::CallTool, b"ping".to_vec())
        .unwrap();
    assert_eq!(settled(outcome), b"pong:ping");

    // No mount covers the kind: routing fault, not a denial.
    assert!(matches!(
        app.perform(5, 1, EffectKind::EmitMetric, b"tick".to_vec()),
        Err(Fault::Route)
    ));
}

#[test]
fn ceiling_denies_inside_stack() {
    // The mount's mask covers the kind but the manifest ceiling does
    // not — the ceiling denies before the handler runs.
    let mut app = App::<std::io::Error>::admit(manifest("echo", EffectKind::CallTool.bit()), 8);
    app.mount(
        "echo",
        EffectKind::CallTool.bit() | EffectKind::ReadWorkspace.bit(),
        |_| Ok(Answer::Settle(b"never".to_vec())),
    )
    .unwrap();
    assert!(matches!(
        app.perform(1, 1, EffectKind::ReadWorkspace, b"state".to_vec()),
        Ok(Disposition::Denied)
    ));
}

#[test]
fn kind_tags_round_trip() {
    assert_eq!(kind_tag(EffectKind::CallModel), "call-model");
    assert_eq!(
        orditela_sdk::kind_from_tag("call-tool"),
        Some(EffectKind::CallTool)
    );
    assert_eq!(orditela_sdk::kind_from_tag("bogus"), None);
}

/// A spawned `orditela-bridge` child for wire-protocol tests.
struct Bridge {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl Bridge {
    fn spawn() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_orditela-bridge"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Bridge {
            stdin: child.stdin.take().unwrap(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn ask(&mut self, command: &str) -> String {
        self.stdin
            .write_all(command.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .unwrap();
        self.line()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"QUIT\n");
        let _ = self.child.wait();
    }
}

#[test]
fn bridge_serves_manifest_mount_perform_over_stdio() {
    let mut bridge = Bridge::spawn();
    // Not admitted yet: performs and mounts refuse.
    assert_eq!(
        bridge.ask(&format!("MOUNT {} 2", hex(b"echo"))),
        "ERR not-admitted"
    );
    // Admit the manifest document (name "app", handler "echo",
    // ceiling = call-tool + emit-metric = 0x42).
    let document = format!(
        "CAPMANIFEST 1\nNAME {}\nHANDLER {}\nCEILING 66\nFLOOR 0 0 0 0\n",
        hex(b"app"),
        hex(b"echo")
    );
    assert_eq!(
        bridge.ask(&format!("ADMIT {}", hex(document.as_bytes()))),
        "OK"
    );
    // A malformed manifest is refused.
    assert!(matches!(
        bridge.ask(&format!("ADMIT {}", hex(b"CAPMANIFEST 1\n"))).as_str(),
        line if line.starts_with("ERR")
    ));

    // Mounts the manifest does not declare are refused.
    assert!(matches!(
        bridge.ask(&format!("MOUNT {} 2", hex(b"rogue"))).as_str(),
        line if line.starts_with("ERR")
    ));
    assert_eq!(bridge.ask(&format!("MOUNT {} 2", hex(b"echo"))), "OK");

    // PERFORM relays DISPATCH; the client settles it.
    bridge
        .stdin
        .write_all(format!("PERFORM 9 1 call-tool {}\n", hex(b"ping")).as_bytes())
        .unwrap();
    let dispatch = bridge.line();
    let parts: Vec<&str> = dispatch.split(' ').collect();
    assert_eq!(parts[0], "DISPATCH");
    let dseq = parts[1];
    assert_eq!(parts[2], hex(b"echo"));
    assert_eq!(parts[3], "call-tool");
    assert_eq!(String::from_utf8(unhex(parts[4])).unwrap(), "ping");
    bridge
        .stdin
        .write_all(format!("SETTLE {dseq} {}\n", hex(b"pong:ping")).as_bytes())
        .unwrap();
    assert_eq!(bridge.line(), format!("SETTLED {}", hex(b"pong:ping")));

    // A denied dispatch surfaces as DENIED.
    bridge
        .stdin
        .write_all(format!("PERFORM 9 1 call-tool {}\n", hex(b"halt")).as_bytes())
        .unwrap();
    let dispatch = bridge.line();
    let dseq: Vec<&str> = dispatch.split(' ').collect();
    bridge
        .stdin
        .write_all(format!("DENY {}\n", dseq[1]).as_bytes())
        .unwrap();
    assert_eq!(bridge.line(), "DENIED");

    // An unknown kind has no route.
    assert_eq!(
        bridge.ask(&format!("PERFORM 9 1 emit-metric {}", hex(b"x"))),
        "ERR no-route"
    );

    // The span log is inspectable and carries W3C traceparents.
    bridge.stdin.write_all(b"SPANS\n").unwrap();
    let mut spans = Vec::new();
    loop {
        let line = bridge.line();
        if line == "END" {
            break;
        }
        spans.push(line);
    }
    assert_eq!(spans.len(), 3); // run-root + settled span + denied span
    assert!(spans[0].starts_with("SPAN 1 00-"));
    // Every effect span shares the run root's trace id.
    fn trace_id(line: &str) -> &str {
        line.split(' ').nth(2).unwrap().split('-').nth(1).unwrap()
    }
    assert_eq!(trace_id(&spans[0]), trace_id(&spans[1]));
    assert_eq!(trace_id(&spans[0]), trace_id(&spans[2]));
}

/// The acceptance e2e: the derivative Go application declares only a
/// CapManifest, mounts its custom EffectHandler through the Go SDK and
/// completes a perform end-to-end.
#[test]
fn go_sdk_end_to_end() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/go-echo");
    let output = Command::new("go")
        .arg("run")
        .arg(".")
        .current_dir(&root)
        .env("ORDITELA_BRIDGE", env!("CARGO_BIN_EXE_orditela-bridge"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "go example failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SETTLED pong:ping"), "stdout: {stdout}");
    assert!(stdout.contains("SPAN 00-"), "stdout: {stdout}");
}

/// Resolve the real Dart VM when `dart` is a Flutter wrapper. The wrapper
/// rewrites shared Flutter engine state on every invocation; the embedded
/// SDK binary runs the same language toolchain without touching that global
/// installation. Standalone Dart installations fall back to the PATH entry.
fn dart_program() -> std::path::PathBuf {
    let requested = std::env::var_os("DART").unwrap_or_else(|| "dart".into());
    let requested_path = std::path::Path::new(&requested);
    let on_path = if requested_path.components().count() == 1 {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(&requested))
            .find(|candidate| candidate.is_file())
    } else {
        Some(requested_path.to_path_buf())
    };
    if let Some(resolved) = on_path.and_then(|path| path.canonicalize().ok())
        && let Some(bin) = resolved.parent()
    {
        let executable = if cfg!(windows) { "dart.exe" } else { "dart" };
        let embedded = bin.join("cache/dart-sdk/bin").join(executable);
        if embedded.is_file() {
            return embedded;
        }
    }
    std::path::PathBuf::from(requested)
}

/// The Dart SDK e2e: the derivative application mounts its custom
/// EffectHandler through `sdk/dart` and settles a perform end-to-end.
#[test]
fn dart_sdk_end_to_end() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/dart-echo");
    let dart = dart_program();
    let pub_cache = root.join(".pub-cache");
    let pub_get = Command::new(&dart)
        .args(["--suppress-analytics", "pub", "get", "--offline"])
        .current_dir(&root)
        .env("PUB_CACHE", &pub_cache)
        .output()
        .unwrap();
    assert!(
        pub_get.status.success(),
        "dart pub get failed: {}",
        String::from_utf8_lossy(&pub_get.stderr)
    );
    let output = Command::new(&dart)
        .args(["--suppress-analytics", "run"])
        .current_dir(&root)
        .env("PUB_CACHE", &pub_cache)
        .env("ORDITELA_BRIDGE", env!("CARGO_BIN_EXE_orditela-bridge"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "dart example failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SETTLED pong:ping"), "stdout: {stdout}");
    assert!(stdout.contains("SPAN 00-"), "stdout: {stdout}");
}

/// The TypeScript SDK e2e: the derivative application mounts its custom
/// EffectHandler through `sdk/typescript` and settles a perform
/// end-to-end. Requires a Node runtime that executes TypeScript
/// sources directly.
#[test]
fn typescript_sdk_end_to_end() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/ts-echo");
    let output = Command::new("node")
        .arg("main.ts")
        .current_dir(&root)
        .env("ORDITELA_BRIDGE", env!("CARGO_BIN_EXE_orditela-bridge"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "typescript example failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SETTLED pong:ping"), "stdout: {stdout}");
    assert!(stdout.contains("SPAN 00-"), "stdout: {stdout}");
}
