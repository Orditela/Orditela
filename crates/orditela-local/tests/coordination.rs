#![cfg(any(target_os = "macos", target_os = "linux"))]

use orditela_sdk::coordination::{claim_intent, current};
use orditela_sdk::work::{Action, Assignment, State, Work, digest, sha256};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const LEASE_UNTIL: u64 = 4_102_444_800_000;

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn database_id(path: &Path) -> String {
    let metadata = path.symlink_metadata().unwrap();
    digest(&(metadata.dev(), metadata.ino()))
}

fn intent_and_grant(database: &str) -> (Value, Value) {
    let action = json!({
        "id":"action","stepId":"step","agent":"codex","model":"model",
        "step":"Edit","scope":["note.md"],"dependsOn":[],
        "assignmentRev":0,"policyId":"manual","ack":{"proof":"ack"},
        "generation":1,"epoch":1,"state":"acknowledged","coordinated":true
    });
    let work = json!({
        "workId":"work","generation":1,"epoch":1,"stopped":false,
        "scope":["note.md"],"coordination":{},"actions":[action]
    });
    let base = claim_intent(&work, &work["actions"][0]).unwrap();
    let mut intent = base.clone();
    let fields = intent.as_object_mut().unwrap();
    fields.insert("database".into(), json!(database));
    fields.insert(
        "command".into(),
        json!({"runId":"run","commandId":"command","attemptToken":"attempt"}),
    );
    let grant = json!({
        "database":database,"runtimeVersion":"0.3.0","runId":"run",
        "commandId":"command","attemptToken":"attempt","identity":base["identity"],
        "context":base["context"],"claimant":base["claimant"],
        "assignment":base["assignment"],"authorizationDigest":"authorization",
        "bindingDigest":"binding","leaseUntilUnixMs":LEASE_UNTIL
    });
    (intent, grant)
}

fn coordinated_work(database: &str) -> Work {
    let (intent, grant) = intent_and_grant(database);
    Work {
        work_id: "work".into(),
        revision: 1,
        generation: 1,
        epoch: 1,
        goal: "goal".into(),
        requirements: vec!["requirement".into()],
        scope: vec!["note.md".into()],
        stopped: false,
        history: Vec::new(),
        actions: vec![Action {
            task: Assignment {
                id: "action".into(),
                step_id: "step".into(),
                agent: "codex".into(),
                model: "model".into(),
                step: "Edit".into(),
                scope: vec!["note.md".into()],
                depends_on: Vec::new(),
                assignment_rev: 0,
                policy_id: "manual".into(),
            },
            generation: 1,
            epoch: 1,
            state: State::Running,
            coordinated: true,
            evidence: Vec::new(),
            ack: Some(json!({"proof":"ack"})),
            receipt: None,
            binding: None,
            proposal: None,
            reviewed: false,
            run: None,
            intent: Some(intent),
            before_admission: false,
            grant: Some(grant),
            execution_grant: None,
            execution_settled: false,
            settled: false,
            cleanup_pending: false,
            stop_cause: None,
        }],
        coordination: json!({}),
    }
}

fn wal_fixture() -> (tempfile::TempDir, PathBuf) {
    let source = tempfile::tempdir().unwrap();
    let source_db = source.path().join("claims.sqlite");
    let conn = Connection::open(&source_db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE fixture (id INTEGER PRIMARY KEY, value INTEGER NOT NULL);
         INSERT INTO fixture (value) VALUES (0);",
    )
    .unwrap();

    let copied = copy_store(&source_db);
    drop(conn);
    copied
}

fn copy_store(source_db: &Path) -> (tempfile::TempDir, PathBuf) {
    let state = tempfile::tempdir().unwrap();
    let coordination = state.path().join("coordination");
    fs::create_dir(&coordination).unwrap();
    mode(&coordination, 0o700);
    let db = coordination.join("claims.sqlite");
    for suffix in ["", "-wal", "-shm"] {
        let name = format!("claims.sqlite{suffix}");
        fs::copy(source_db.with_file_name(&name), coordination.join(&name)).unwrap();
        mode(&coordination.join(&name), 0o600);
    }
    (state, db)
}

fn acativa_tail_wal_fixture(rollback: bool) -> (tempfile::TempDir, PathBuf) {
    acativa_wal_fixture(rollback, false, false)
}

fn acativa_commitless_restart_wal_fixture(rollback: bool) -> (tempfile::TempDir, PathBuf) {
    acativa_wal_fixture(rollback, false, true)
}

fn acativa_checkpointed_empty_wal_fixture() -> (tempfile::TempDir, PathBuf) {
    acativa_wal_fixture(false, true, false)
}

fn acativa_wal_fixture(
    rollback: bool,
    checkpointed_empty: bool,
    restart_before_tail: bool,
) -> (tempfile::TempDir, PathBuf) {
    let (_, grant) = intent_and_grant("unused");
    let run = grant["runId"].as_str().unwrap();
    let command = grant["commandId"].as_str().unwrap();
    let attempt = grant["attemptToken"].as_str().unwrap();
    let identity = grant["identity"].as_str().unwrap();
    let context = grant["context"].as_str().unwrap();
    let claimant = grant["claimant"].as_str().unwrap();
    let assignment = grant["assignment"].as_str().unwrap();
    let authorization = grant["authorizationDigest"].as_str().unwrap();
    let binding = grant["bindingDigest"].as_str().unwrap();
    let workflow = json!({
        "schema":"acativa.workflow.v1","metadata":{"id":format!("work-{identity}"),"name":"Assigned work","version":"1"},
        "actorSlots":[{"id":"worker","kind":"actor","label":"Worker","entry":true}],
        "initial":"assigned",
        "states":[{"id":"assigned","kind":"actor","label":"Assigned","binding":"worker"},
            {"id":"finished","kind":"succeed","label":"Finished"},{"id":"failed","kind":"fail","label":"Failed"}],
        "transitions":[{"id":"finish","from":"assigned","to":"finished","event":"success"},
                       {"id":"fail","from":"assigned","to":"failed","event":"failure"}]
    });
    let bindings = json!([{"slotId":"worker","valueId":claimant,"revision":1}]);
    let revision = digest(&workflow);
    let semantics = digest(&(&workflow, &bindings));
    let mut commands = serde_json::Map::new();
    commands.insert(
        command.to_owned(),
        json!({"id":command,"kind":"actor","bindingId":"worker","attemptToken":attempt,"status":"running"}),
    );
    let snapshot = json!({
        "runId":run,"definitionDigest":revision,"semanticsDigest":semantics,
        "input":{"assignment":assignment},"contextId":context,"status":"running","commands":commands
    });

    let source = tempfile::tempdir().unwrap();
    let source_db = source.path().join("claims.sqlite");
    let conn = Connection::open(&source_db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA wal_autocheckpoint=0;
         PRAGMA cache_size=1;
         PRAGMA user_version=1;
         CREATE TABLE strategy_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE strategy_runs (
           run_id TEXT PRIMARY KEY, snapshot_json TEXT NOT NULL, revision_digest TEXT NOT NULL,
           idempotency_key TEXT NOT NULL, context_id TEXT NOT NULL,
           terminal INTEGER NOT NULL, semantics_digest TEXT NOT NULL
         );
         CREATE TABLE strategy_commands (
           run_id TEXT NOT NULL, command_id TEXT NOT NULL, attempt_token TEXT NOT NULL,
           kind TEXT NOT NULL, lease_owner TEXT, status TEXT NOT NULL, lease_until INTEGER
         );
         CREATE TABLE strategy_definitions (
           revision_digest TEXT PRIMARY KEY, semantics_digest TEXT NOT NULL
         );
         CREATE TABLE strategy_authorizations (
           revision_digest TEXT NOT NULL, active INTEGER NOT NULL,
           authorization_digest TEXT NOT NULL, binding_digest TEXT NOT NULL,
           revision INTEGER NOT NULL, semantics_digest TEXT NOT NULL
         );
         CREATE TABLE strategy_bindings (
           revision_digest TEXT NOT NULL, slot_id TEXT NOT NULL, value_id TEXT NOT NULL,
           ordinal INTEGER NOT NULL, revision INTEGER NOT NULL,
           model TEXT NOT NULL, reasoning_effort TEXT NOT NULL
         );
         CREATE TABLE tail_fixture (id INTEGER PRIMARY KEY, value BLOB NOT NULL);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_meta (key, value) VALUES ('version', '1')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_runs VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
        params![
            run,
            snapshot.to_string(),
            &revision,
            identity,
            context,
            &semantics
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_commands VALUES (?1, ?2, ?3, 'actor', ?4, 'running', ?5)",
        params![
            run,
            command,
            attempt,
            claimant,
            i64::try_from(LEASE_UNTIL).unwrap()
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_definitions VALUES (?1, ?2)",
        params![&revision, &semantics],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_authorizations VALUES (?1, 1, ?2, ?3, 1, ?4)",
        params![&revision, authorization, binding, &semantics],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO strategy_bindings VALUES (?1, 'worker', ?2, 0, 1, '', '')",
        params![&revision, claimant],
    )
    .unwrap();

    let conn = if checkpointed_empty {
        drop(conn);
        let conn = Connection::open(&source_db).unwrap();
        let runs: i64 = conn
            .query_row("SELECT count(*) FROM strategy_runs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(runs, 1);
        assert_eq!(
            fs::metadata(source_db.with_file_name("claims.sqlite-wal"))
                .unwrap()
                .len(),
            0
        );
        conn
    } else {
        if restart_before_tail {
            let (busy, logged, backfilled): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(RESTART)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap();
            assert_eq!(busy, 0);
            assert!(logged > 0);
            assert_eq!(logged, backfilled);
        }
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        for _ in 0..100 {
            conn.execute_batch("INSERT INTO tail_fixture (value) VALUES (zeroblob(2000))")
                .unwrap();
        }
        if rollback {
            conn.execute_batch("ROLLBACK").unwrap();
        }
        conn
    };
    let copied = copy_store(&source_db);
    if !checkpointed_empty && !rollback {
        conn.execute_batch("ROLLBACK").unwrap();
    }
    drop(conn);
    copied
}

fn wal_has_frames_after_last_commit(db: &Path) -> bool {
    let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
    let page_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
    let frame_size = 24 + page_size;
    let frames = (wal.len() - 32) / frame_size;
    assert_eq!((wal.len() - 32) % frame_size, 0);
    let mut last_commit = 0;
    for frame in 1..=frames {
        let start = 32 + (frame - 1) * frame_size;
        if u32::from_be_bytes(wal[start + 4..start + 8].try_into().unwrap()) != 0 {
            last_commit = frame;
        }
    }
    assert!(last_commit > 0);
    frames > last_commit
}

fn store_snapshot(state: &Path) -> BTreeMap<String, (u64, String)> {
    let mut files = BTreeMap::new();
    let coordination = state.join("coordination");
    if !coordination.exists() {
        return files;
    }
    for entry in fs::read_dir(coordination).unwrap() {
        let entry = entry.unwrap();
        let bytes = fs::read(entry.path()).unwrap();
        files.insert(
            entry.file_name().to_string_lossy().into_owned(),
            (bytes.len() as u64, sha256(&bytes)),
        );
    }
    files
}

fn committed_content_snapshot(state: &Path) -> BTreeMap<String, (u64, String)> {
    store_snapshot(state)
        .into_iter()
        .filter(|(name, _)| !name.ends_with("-shm"))
        .collect()
}

#[test]
fn coordinated_check_reads_committed_state_with_checkpointed_empty_wal() {
    let (state, db) = acativa_checkpointed_empty_wal_fixture();
    assert_eq!(
        fs::metadata(db.with_extension("sqlite-wal")).unwrap().len(),
        0
    );
    assert_eq!(
        fs::metadata(db.with_extension("sqlite-shm")).unwrap().len(),
        32_768
    );
    let shm = fs::read(db.with_extension("sqlite-shm")).unwrap();
    assert_eq!(u16::from_ne_bytes(shm[14..16].try_into().unwrap()), 0);
    let before = committed_content_snapshot(state.path());
    let work = coordinated_work(&database_id(&db));
    current(&work, 0, state.path(), false).unwrap();
    assert_eq!(committed_content_snapshot(state.path()), before);
}

#[test]
fn coordinated_check_reads_committed_state_with_uncommitted_or_rolled_back_wal_tail() {
    for rollback in [false, true] {
        let (state, db) = acativa_tail_wal_fixture(rollback);
        assert!(wal_has_frames_after_last_commit(&db), "rollback={rollback}");
        let before = committed_content_snapshot(state.path());
        let work = coordinated_work(&database_id(&db));
        current(&work, 0, state.path(), false).unwrap();
        assert_eq!(
            committed_content_snapshot(state.path()),
            before,
            "rollback={rollback}"
        );
    }
}

#[test]
fn coordinated_check_reads_committed_state_with_commitless_restarted_wal_generation() {
    for rollback in [false, true] {
        let (state, db) = acativa_commitless_restart_wal_fixture(rollback);
        let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
        assert!(wal.len() > 32, "rollback={rollback}");
        let page_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
        assert_eq!(
            (wal.len() - 32) % (24 + page_size),
            0,
            "rollback={rollback}"
        );
        let shm = fs::read(db.with_extension("sqlite-shm")).unwrap();
        assert_eq!(
            u32::from_ne_bytes(shm[16..20].try_into().unwrap()),
            0,
            "rollback={rollback}"
        );
        assert_ne!(
            u32::from_ne_bytes(shm[20..24].try_into().unwrap()),
            0,
            "rollback={rollback}"
        );
        let before = committed_content_snapshot(state.path());
        let work = coordinated_work(&database_id(&db));
        current(&work, 0, state.path(), false).unwrap();
        assert_eq!(
            committed_content_snapshot(state.path()),
            before,
            "rollback={rollback}"
        );
    }
}

#[test]
fn coordinated_check_missing_store_fails_closed_without_creation() {
    let state = tempfile::tempdir().unwrap();
    let coordination = state.path().join("coordination");
    fs::create_dir(&coordination).unwrap();
    mode(&coordination, 0o700);
    let work = coordinated_work("missing");
    let error = current(&work, 0, state.path(), false).err().unwrap();
    assert_eq!(error, "claim_database_mismatch");
    assert!(store_snapshot(state.path()).is_empty());
}

#[test]
fn coordinated_check_incomplete_wal_fails_closed_without_mutation() {
    for case in ["missing-wal", "missing-shm", "truncated-wal", "empty"] {
        let (state, db) = wal_fixture();
        let wal = db.with_extension("sqlite-wal");
        let shm = db.with_extension("sqlite-shm");
        match case {
            "missing-wal" => fs::remove_file(&wal).unwrap(),
            "missing-shm" => fs::remove_file(&shm).unwrap(),
            "truncated-wal" => {
                let len = fs::metadata(&wal).unwrap().len();
                fs::File::options()
                    .write(true)
                    .open(&wal)
                    .unwrap()
                    .set_len(len / 2)
                    .unwrap();
            }
            "empty" => {
                fs::write(&wal, b"").unwrap();
                fs::write(&shm, b"").unwrap();
            }
            _ => unreachable!(),
        }
        let before = store_snapshot(state.path());
        let work = coordinated_work(&database_id(&db));
        let error = current(&work, 0, state.path(), false).err().unwrap();
        assert_eq!(error, "unsafe_claim_side_file", "{case}");
        assert_eq!(store_snapshot(state.path()), before, "{case}");
    }
}
