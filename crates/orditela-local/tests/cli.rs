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

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn work_waits_for_the_original_writer_then_commits_once() {
    use serde_json::{Value, json};
    use std::sync::mpsc;
    use std::time::Duration;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state");
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let init = json!({"workId":"notes","workspace":workspace,"goal":"Review notes",
        "requirements":[],"scope":["note.md"]});
    success(call(&dir, "work", &["init"], init.to_string().as_bytes()));
    let host = orditela_local::LocalHost::open(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_orditela"))
        .arg("work")
        .arg(&dir)
        .arg("revise")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"epoch":1,"requirements":["Keep title"]}"#)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || tx.send(child.wait_with_output().unwrap()).unwrap());
    let pending = rx.recv_timeout(Duration::from_millis(1600));
    drop(host);
    assert!(matches!(pending, Err(mpsc::RecvTimeoutError::Timeout)));
    let result = success(rx.recv_timeout(Duration::from_secs(10)).unwrap());
    waiter.join().unwrap();
    let status = success(call(&dir, "work", &["status"], b""));
    assert_eq!(result, status);
    let data: Value = serde_json::from_str(&status).unwrap();
    assert_eq!(data["epoch"], 2);
    assert_eq!(data["history"].as_array().unwrap().len(), 2);
    success(call(&dir, "work", &["stop"], br#"{"epoch":2}"#));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn work_plan_and_manual_authority_survive_reopen_without_overlap() {
    use serde_json::{Value, json};
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("repo");
    std::fs::create_dir(&workspace).unwrap();
    let note = workspace.join("note.md");
    std::fs::write(&note, b"abc").unwrap();
    let init = json!({"workId":"notes","workspace":workspace,"goal":"Review notes",
        "requirements":[],"scope":["note.md"]});
    let manual = json!({"id":"read","stepId":"read","step":"Read","agent":"codex",
        "model":"default","scope":["note.md"],"epoch":1});
    let plan = json!({"epoch":1,"steps":[{"stepId":"edit","step":"Edit","agent":"codex",
        "model":"default","scope":["note.md"]}]});
    let context = json!({"id":"read","path":"note.md"});
    for transition in ["retarget", "revise", "reassign"] {
        let dir = root.path().join(transition);
        let invoke =
            |op: &str, data: &Value| call(&dir, "work", &[op], data.to_string().as_bytes());
        let work = |op: &str, data: &Value| {
            serde_json::from_str::<Value>(&success(invoke(op, data))).unwrap()
        };
        work("init", &init);
        if transition == "reassign" {
            let before = work("assign", &manual);
            let rejected = invoke("plan", &plan);
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("manual_assignment_active"));
            assert_eq!(work("status", &json!({})), before);
            assert_eq!(work("context", &context)["content"], "abc");
            work("reassign", &json!({"epoch":1}));
            let mut next = plan.clone();
            next["epoch"] = json!(2);
            let planned = work("plan", &next);
            assert_eq!(planned["actions"][0]["state"], "stopped");
            assert!(!invoke("context", &context).status.success());
            assert_eq!(
                work(
                    "context",
                    &json!({"id":planned["actions"][1]["id"],"path":"note.md"})
                )["content"],
                "abc"
            );
            assert_eq!(work("status", &json!({})), planned);
            continue;
        }
        let planned = work("plan", &plan);
        let changed = work(
            transition,
            &json!({"epoch":1,"goal":"Index notes","requirements":["Keep title"]}),
        );
        assert_eq!(changed["epoch"], 2);
        assert_eq!(
            changed["generation"],
            if transition == "retarget" { 2 } else { 1 }
        );
        assert_eq!(changed["actions"][0]["state"], "stopped");
        assert_eq!(changed["coordination"], json!({}));
        assert_eq!(
            changed["history"].as_array().unwrap().last().unwrap()["previousCoordination"],
            planned["coordination"]
        );
        assert_eq!(work("status", &json!({})), changed);
        let mut next = manual.clone();
        next["epoch"] = json!(2);
        let assigned = work("assign", &next);
        assert_eq!(work("status", &json!({})), assigned);
        assert_eq!(work("context", &context)["content"], "abc");
        assert!(
            !invoke(
                "context",
                &json!({"id":planned["actions"][0]["id"],"path":"note.md"})
            )
            .status
            .success()
        );
    }
    assert_eq!(std::fs::read(note).unwrap(), b"abc");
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
