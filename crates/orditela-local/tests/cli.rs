use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn call(dir: &Path, verb: &str, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_orditela"))
        .args([OsStr::new(verb), dir.as_os_str()])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_user_can_review_and_publish_real_bytes_across_cli_invocations() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state");
    let draft = b"First line.\nSecond line.\n";
    success(call(&dir, "init", &[], b""));
    success(call(&dir, "propose", &["doc", "0"], draft));
    assert_eq!(
        success(call(&dir, "proposal", &["doc"], b"")).as_bytes(),
        draft
    );
    assert!(!call(&dir, "publish", &["doc"], b"").status.success());
    success(call(&dir, "comment", &["doc"], b"Read both lines."));
    success(call(&dir, "publish", &["doc"], b""));
    assert_eq!(
        success(call(&dir, "artifact", &["doc"], b"")).as_bytes(),
        draft
    );
    assert!(success(call(&dir, "inspect", &["doc"], b"")).contains("state=Completed"));

    success(call(&dir, "propose", &["stale", "0"], b"Wrong base."));
    success(call(&dir, "comment", &["stale"], b"Reviewed."));
    assert!(!call(&dir, "publish", &["stale"], b"").status.success());
    assert!(
        success(call(&dir, "inspect", &["stale"], b"")).contains("conflict(current_revision=1)")
    );
    assert_eq!(
        success(call(&dir, "artifact", &["doc"], b"")).as_bytes(),
        draft
    );

    assert!(!call(&dir, "demo", &[], b"").status.success());
    assert_eq!(
        success(call(&dir, "artifact", &["doc"], b"")).as_bytes(),
        draft
    );
    success(call(&dir, "propose", &["stop", "1"], b"Not yet sent."));
    assert!(success(call(&dir, "cancel", &["stop"], b"")).contains("state=Active"));
    assert!(success(call(&dir, "stop-if-unsent", &["stop"], b"")).contains("state=Stopped"));
    assert!(!call(&dir, "stop-if-unsent", &["doc"], b"").status.success());
}
