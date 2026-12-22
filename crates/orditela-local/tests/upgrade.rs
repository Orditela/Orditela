//! Mixed-version compatibility matrix for the durable stores. A store
//! written by an older supported binary upgrades additively in place —
//! every row survives — while a store written by a newer binary, or a
//! foreign database wearing the same filename, refuses before any
//! mutation. The DDL fixtures below are frozen snapshots of the v1
//! on-disk contract, deliberately not derived from today's schema.
use std::path::Path;

use orditela_local::{ArtifactStore, Error, LocalHost, RunState, inspect};

const JOURNAL_APP: i64 = 0x4f52444a;
const ARTIFACT_APP: i64 = 0x4f524441;
const CURRENT: i64 = 2;

const INITIAL_JOURNAL: &str = "
CREATE TABLE owner (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    domain TEXT NOT NULL,
    epoch INTEGER NOT NULL
);
CREATE TABLE admissions (
    domain TEXT NOT NULL,
    key TEXT NOT NULL,
    run INTEGER NOT NULL,
    PRIMARY KEY (domain, key)
);
CREATE TABLE runs (
    domain TEXT NOT NULL,
    run INTEGER NOT NULL,
    expected INTEGER NOT NULL,
    body TEXT NOT NULL,
    state TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL,
    revoked INTEGER NOT NULL,
    grant_generation INTEGER NOT NULL,
    comment TEXT,
    PRIMARY KEY (domain, run)
);
CREATE TABLE effects (
    domain TEXT NOT NULL,
    run INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    outcome_kind TEXT,
    outcome_value INTEGER,
    PRIMARY KEY (domain, run)
);
";

const INITIAL_ARTIFACT: &str = "
CREATE TABLE revisions (
    domain TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (domain, revision)
);
CREATE TABLE receipts (
    domain TEXT NOT NULL,
    run INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    outcome_kind TEXT NOT NULL,
    outcome_value INTEGER NOT NULL,
    PRIMARY KEY (domain, run, attempt, ordinal)
);
";

fn header(path: &Path) -> (i64, i64) {
    let conn = rusqlite::Connection::open(path).unwrap();
    (
        conn.query_row("PRAGMA application_id", [], |row| row.get(0))
            .unwrap(),
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap(),
    )
}

fn migration_ledger(path: &Path) -> Vec<i64> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT version FROM schema_migrations ORDER BY version")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<Vec<i64>, _>>()
        .unwrap()
}

/// A v1 journal store upgrades in place: the ledger records the applied
/// step, every v1 row survives verbatim, and the upgraded store serves
/// the host API normally.
#[test]
fn journal_upgrades_in_place_preserving_rows() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("journal.sqlite3");
    {
        let conn = rusqlite::Connection::open(&journal).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA application_id = {JOURNAL_APP}; PRAGMA user_version = 1;"
        ))
        .unwrap();
        conn.execute_batch(INITIAL_JOURNAL).unwrap();
        conn.execute(
            "INSERT INTO owner (id, domain, epoch) VALUES (1, 'dom-legacy', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO admissions (domain, key, run)
             VALUES ('dom-legacy', 'legacy-key', 7)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs
             (domain, run, expected, body, state, cancel_requested,
              revoked, grant_generation, comment)
             VALUES ('dom-legacy', 7, 0, 'legacy-body', 'active', 0, 0, 9,
                     'v1 comment')",
            [],
        )
        .unwrap();
    }

    let host = LocalHost::open(dir.path()).unwrap();
    drop(host);

    assert_eq!(header(&journal), (JOURNAL_APP, CURRENT));
    assert_eq!(migration_ledger(&journal), vec![2]);

    // Every v1 row survived the additive upgrade verbatim.
    let snapshot = inspect(dir.path(), "legacy-key").unwrap();
    assert_eq!(snapshot.state, RunState::Active);
    assert_eq!(snapshot.run.run, 7);
    assert_eq!(snapshot.comment.as_deref(), Some("v1 comment"));
}

/// The artifact store obeys the same matrix: a v1 file upgrades in place
/// and its committed revisions remain readable.
#[test]
fn artifact_upgrades_in_place_preserving_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("artifacts.sqlite3");
    {
        let conn = rusqlite::Connection::open(&store_path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA application_id = {ARTIFACT_APP}; PRAGMA user_version = 1;"
        ))
        .unwrap();
        conn.execute_batch(INITIAL_ARTIFACT).unwrap();
        conn.execute(
            "INSERT INTO revisions (domain, revision, body)
             VALUES ('dom-legacy', 3, 'legacy-body')",
            [],
        )
        .unwrap();
    }

    let store = ArtifactStore::open(&store_path).unwrap();
    assert_eq!(header(&store_path), (ARTIFACT_APP, CURRENT));
    assert_eq!(migration_ledger(&store_path), vec![2]);
    assert_eq!(
        store.read_revision("dom-legacy", 3).unwrap().as_deref(),
        Some("legacy-body")
    );
}

/// A store newer than this binary supports is refused before any
/// mutation: header untouched, no migration table grafted on.
#[test]
fn newer_store_refuses_before_any_mutation() {
    let dir = tempfile::tempdir().unwrap();
    for (name, app) in [
        ("journal.sqlite3", JOURNAL_APP),
        ("artifacts.sqlite3", ARTIFACT_APP),
    ] {
        let path = dir.path().join(name);
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA application_id = {app}; PRAGMA user_version = 99;
                 CREATE TABLE sentinel(v TEXT);
                 INSERT INTO sentinel VALUES ('keep');"
            ))
            .unwrap();
        }
        let refused = match name {
            "journal.sqlite3" => LocalHost::open(dir.path()).map(|_| ()),
            _ => ArtifactStore::open(&path).map(|_| ()),
        };
        assert!(matches!(refused, Err(Error::Unsupported)), "{name}");
        assert_eq!(header(&path), (app, 99));
        let conn = rusqlite::Connection::open(&path).unwrap();
        let grafted: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema
                 WHERE name = 'schema_migrations')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!grafted, "{name} gained a migration ledger");
        let kept: String = conn
            .query_row("SELECT v FROM sentinel", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, "keep");
    }
}
