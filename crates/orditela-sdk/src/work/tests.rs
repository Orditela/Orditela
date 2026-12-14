use super::*;
use artifact::{files, sha256};
use std::fs;

#[test]
fn originals_are_confined_and_distinguish_missing_from_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("note.md");
    assert_eq!(source(root, "note.md").unwrap(), None);
    verify_source(root, "note.md", None).unwrap();
    fs::write(&path, "abc").unwrap();
    let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(source(root, "note.md").unwrap().as_deref(), Some("abc"));
    assert_eq!(sha256(b"abc"), hash);
    verify_source(root, "note.md", Some(hash)).unwrap();
    assert!(verify_source(root, "note.md", None).is_err());
    for invalid in [".env", "inner/.private", "a:b", "absent/file"] {
        assert!(source(root, invalid).is_err());
    }
    std::os::unix::fs::symlink(root, root.join("parent")).unwrap();
    assert!(source(root, "parent/note.md").is_err());
    fs::hard_link(&path, root.join("alias")).unwrap();
    assert!(source(root, "note.md").is_err());
    fs::write(root.join("binary"), [0xff]).unwrap();
    assert!(source(root, "binary").is_err());
}

#[test]
fn current_scope_and_dependencies_are_shared_by_all_consumers() {
    let mut work = new_work();
    let first: Assignment =
        serde_json::from_value(json!({"id":"a","stepId":"read","agent":"codex",
        "model":"default","step":"Read","scope":["note.md"]}))
        .unwrap();
    let second: Assignment =
        serde_json::from_value(json!({"id":"b","stepId":"edit","agent":"claude",
        "model":"default","step":"Edit","scope":["note.md"],"dependsOn":["a"]}))
        .unwrap();
    work.assign(first, false).unwrap();
    work.assign(second, false).unwrap();
    let view = work.view().unwrap();
    let task = authorized(&view, "a").unwrap();
    assert!(in_scope(&view, task, "note.md").is_ok());
    assert!(in_scope(&view, task, "other.md").is_err());
    assert!(authorized(&view, "b").is_err());
    work.revise("stop", &json!({"epoch":1})).unwrap();
    let view = work.view().unwrap();
    assert!(authorized(&view, "a").is_err());
    assert_eq!(action(&view, "a").unwrap()["state"], "stopped");
}

fn new_work() -> Work {
    Work::new(&json!({"workId":"manual","goal":"Review a document","requirements":["Keep the title"],"scope":["note.md"]})).unwrap()
}

#[test]
fn revocation_preserves_history_and_never_reopens_an_assignment() {
    let mut work = new_work();
    let task:Assignment=serde_json::from_value(json!({"id":"edit","agent":"codex","model":"default","stepId":"heading","step":"update heading","scope":["note.md"]})).unwrap();
    work.assign(task.clone(), false).unwrap();
    let stored = serde_json::to_vec(&work).unwrap();
    let mut work: Work = serde_json::from_slice(&stored).unwrap();
    assert_eq!(work.actions[0].state, State::Assigned);
    assert!(work.eligible(0, true).is_ok());
    work.revise(
        "revise",
        &json!({"epoch":1,"requirements":["Preserve the heading exactly"]}),
    )
    .unwrap();
    assert_eq!((work.generation, work.epoch), (1, 2));
    assert_eq!(work.actions[0].state, State::Stopped);
    assert!(work.eligible(0, true).is_err());
    assert!(work.revise("stop", &json!({"epoch":1})).is_err());
    work.revise("stop", &json!({"epoch":2})).unwrap();
    assert!(work.ready().is_err());
    work.revise("resume", &json!({"epoch":3})).unwrap();
    assert!(work.assign(task, false).is_err());
    work.revise(
        "retarget",
        &json!({"epoch":4,"goal":"Review the index","requirements":[]}),
    )
    .unwrap();
    assert_eq!((work.generation, work.epoch), (2, 5));
    assert_eq!(work.history[0]["goal"], "Review a document");
}

#[test]
fn installation_is_bound_to_a_real_file_and_exact_base() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("note.md");
    let proposal = |base: Value, content: &str| {
        artifact::Proposal::parse(
            json!({
                "path":"note.md","baseSha256":base,"content":content
            }),
            &["note.md".into()],
        )
        .unwrap()
    };
    let mut p = proposal(Value::Null, "Initial\n");
    let stage = files::stage(dir.path(), &p).unwrap();
    p.stamp = Some(stage.stamp);
    assert!(!files::installed(dir.path(), &p).unwrap());
    stage.install(&p, None).unwrap();
    assert!(files::installed(dir.path(), &p).unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"Initial\n");
    assert!(files::stage(dir.path(), &p).is_err());
    let mut next = proposal(json!(sha256(b"Initial\n")), "Updated\n");
    let stage = files::stage(dir.path(), &next).unwrap();
    next.stamp = Some(stage.stamp);
    stage.install(&next, None).unwrap();
    assert!(files::installed(dir.path(), &next).unwrap());
    assert!(!files::installed(dir.path(), &p).unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"Updated\n");
    let first = p.receipt();
    let second = next.receipt();
    let mut versions = artifact::Deliveries::default();
    versions
        .record("initial", p.base_sha256.as_deref(), &first)
        .unwrap();
    assert!(versions.verify("note.md", Some(&next.sha256)).is_err());
    versions
        .record("updated", next.base_sha256.as_deref(), &second)
        .unwrap();
    let installed = sha256(&fs::read(&path).unwrap());
    versions.verify("note.md", Some(&installed)).unwrap();
    assert_eq!(
        versions.latest("note.md"),
        Some(("updated", installed.as_str()))
    );
    assert_eq!(first["sha256"], sha256(b"Initial\n"));
    assert!(versions.verify("note.md", Some(&p.sha256)).is_err());
    assert!(
        versions
            .record("initial", p.base_sha256.as_deref(), &first)
            .is_err()
    );
    fs::rename(&path, dir.path().join("original")).unwrap();
    fs::write(&path, b"Updated\n").unwrap();
    assert!(!files::installed(dir.path(), &next).unwrap());
    fs::write(&path, b"External edit\n").unwrap();
    assert!(
        versions
            .verify("note.md", Some(&sha256(&fs::read(&path).unwrap())))
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    assert!(versions.verify("note.md", None).is_err());
}

#[test]
fn scope_rejects_aliases_and_raced_changes() {
    for s in [
        "",
        ".git/config",
        "a/../file",
        "./note",
        "/note",
        "n//f",
        "a/",
        "a\\b",
    ] {
        assert!(!valid_path(s));
    }
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("note.md");
    let p = artifact::Proposal::parse(
        json!({"path":"note.md","baseSha256":null,"content":"Title"}),
        &["note.md".into()],
    )
    .unwrap();
    let stage = files::stage(dir.path(), &p).unwrap();
    fs::write(&original, b"Concurrent update").unwrap();
    assert!(stage.install(&p, None).is_err());
    assert_eq!(fs::read(&original).unwrap(), b"Concurrent update");
    std::os::unix::fs::symlink(&original, dir.path().join("link")).unwrap();
    assert!(files::verify(dir.path(), "link", &sha256(b"Concurrent update")).is_err());
}
