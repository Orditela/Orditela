//! Public-API integration tests for the local reference host. The crash
//! fixture re-executes this test binary with `--exact`; it performs the child
//! side only when `ORDITELA_FIXTURE_DIR` is set by the parent test.
use std::path::{Path, PathBuf};
use std::process::Command;

use orditela_local::{
    ArtifactStore, Effect, EffectId, Error, Executor, Invocation, LocalHost, Outcome, Receipt,
    Role, RunId, RunState, Write, inspect,
};

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn open_host(dir: &Path) -> LocalHost {
    LocalHost::open(dir).unwrap()
}

fn artifact_store(dir: &Path) -> ArtifactStore {
    ArtifactStore::open(&dir.join("artifacts.sqlite3")).unwrap()
}

/// Admit, review and publish one proposal end to end.
fn publish_run(
    host: &mut LocalHost,
    store: &mut ArtifactStore,
    key: &str,
    expected: i64,
    body: &str,
) -> (RunId, Effect<Outcome>) {
    let run = host.admit(key, expected, body).unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "reviewed").unwrap();
    let permit = host.prepare(&writer).unwrap();
    let effect = host.publish(&permit, store).unwrap();
    (run, effect)
}

#[test]
fn reviewer_cannot_prepare() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    assert!(matches!(host.prepare(&reviewer), Err(Error::Denied)));
    assert!(host.prepare(&writer).is_ok());
}

#[test]
fn no_comment_means_no_prepare_or_publish() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    assert!(matches!(host.prepare(&writer), Err(Error::Denied)));
    let snapshot = host.snapshot(&run).unwrap();
    assert_eq!(snapshot.state, RunState::Active);
    assert_eq!(snapshot.effect, Effect::Unsent);
    assert_eq!(snapshot.comment, None);
}

#[test]
fn revoked_permit_is_denied_with_zero_external_rows() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    let permit = host.prepare(&writer).unwrap();
    host.revoke(&run).unwrap();
    let mut store = artifact_store(dir.path());
    assert!(matches!(
        host.publish(&permit, &mut store),
        Err(Error::Denied)
    ));
    assert_eq!(store.write_count(&run.domain).unwrap(), 0);
    assert!(matches!(host.prepare(&writer), Err(Error::Denied)));
}

#[test]
fn admission_reuse_is_idempotent_and_conflicts() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let first = host.admit("key", 0, "body").unwrap();
    let again = host.admit("key", 0, "body").unwrap();
    assert_eq!(first, again);
    assert!(matches!(
        host.admit("key", 0, "different"),
        Err(Error::Conflict)
    ));
    assert!(matches!(host.admit("key", 1, "body"), Err(Error::Conflict)));
    let other = host.admit("other-key", 0, "body").unwrap();
    assert_ne!(first.run, other.run);
    assert!(matches!(host.admit("", 0, "b"), Err(Error::Invalid)));
    assert!(matches!(host.admit("k", -1, "b"), Err(Error::Invalid)));
}

#[test]
fn second_host_is_busy_and_permit_is_stale_after_reopen() {
    let dir = tempdir();
    let mut first = open_host(dir.path());
    assert!(matches!(LocalHost::open(dir.path()), Err(Error::Busy)));

    let run = first.admit("doc", 0, "v1").unwrap();
    let writer = first.bind(&run, Role::Writer).unwrap();
    let reviewer = first.bind(&run, Role::Reviewer).unwrap();
    first.comment(&reviewer, "ok").unwrap();
    let permit = first.prepare(&writer).unwrap();
    drop(first);

    let mut second = open_host(dir.path());
    let mut store = artifact_store(dir.path());
    assert!(matches!(
        second.publish(&permit, &mut store),
        Err(Error::Stale)
    ));
    assert_eq!(store.write_count(&run.domain).unwrap(), 0);

    // The durable review survives reopen; a fresh binding publishes normally.
    let writer = second.bind(&run, Role::Writer).unwrap();
    let permit = second.prepare(&writer).unwrap();
    let effect = second.publish(&permit, &mut store).unwrap();
    assert!(matches!(
        effect,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Published(1)
    ));
}

#[test]
fn foreign_run_and_participant_are_rejected() {
    let dir_a = tempdir();
    let dir_b = tempdir();
    let mut host_a = open_host(dir_a.path());
    let mut host_b = open_host(dir_b.path());

    let run_a = host_a.admit("doc", 0, "v1").unwrap();
    assert!(matches!(host_b.snapshot(&run_a), Err(Error::NotFound)));
    assert!(matches!(
        host_b.bind(&run_a, Role::Writer),
        Err(Error::NotFound)
    ));

    let writer_a = host_a.bind(&run_a, Role::Writer).unwrap();
    assert!(matches!(host_b.proposal(&writer_a), Err(Error::Stale)));
    assert!(matches!(host_b.comment(&writer_a, "x"), Err(Error::Stale)));
    assert!(matches!(host_b.prepare(&writer_a), Err(Error::Stale)));

    let bogus = RunId {
        domain: run_a.domain.clone(),
        run: 999,
    };
    assert!(matches!(host_a.snapshot(&bogus), Err(Error::NotFound)));
    assert!(matches!(
        host_a.bind(&bogus, Role::Writer),
        Err(Error::NotFound)
    ));
}

#[test]
fn conditional_conflict_preserves_prior_immutable_revision() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let mut store = artifact_store(dir.path());

    let (run1, effect1) = publish_run(&mut host, &mut store, "doc", 0, "v1");
    assert!(matches!(
        effect1,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Published(1)
    ));
    assert_eq!(host.snapshot(&run1).unwrap().state, RunState::Completed);

    // A second proposal still expecting revision 0 loses to revision 1.
    let run2 = host.admit("doc-2", 0, "v2").unwrap();
    let writer = host.bind(&run2, Role::Writer).unwrap();
    let reviewer = host.bind(&run2, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    let permit = host.prepare(&writer).unwrap();
    let effect2 = host.publish(&permit, &mut store).unwrap();
    assert!(matches!(
        effect2,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Conflict(1)
    ));
    assert_eq!(host.snapshot(&run2).unwrap().state, RunState::Failed);
    assert_eq!(store.write_count(&run1.domain).unwrap(), 1);
    assert_eq!(
        store.read_revision(&run1.domain, 1).unwrap().as_deref(),
        Some("v1")
    );
    assert!(store.read_revision(&run1.domain, 2).unwrap().is_none());

    // The current revision can still be extended by an honest proposal.
    let (run3, effect3) = publish_run(&mut host, &mut store, "doc-3", 1, "v3");
    assert!(matches!(
        effect3,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Published(2)
    ));
    assert_eq!(store.write_count(&run3.domain).unwrap(), 2);
    assert_eq!(
        store.read_revision(&run3.domain, 2).unwrap().as_deref(),
        Some("v3")
    );
}

#[test]
fn cancel_blocks_dispatch_and_only_unsent_confirms_stop() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    let permit = host.prepare(&writer).unwrap();

    host.request_cancel(&run).unwrap();
    let mut store = artifact_store(dir.path());
    assert!(matches!(
        host.publish(&permit, &mut store),
        Err(Error::Denied)
    ));

    let snapshot = host.snapshot(&run).unwrap();
    assert!(snapshot.cancel_requested);
    assert_eq!(snapshot.state, RunState::Active);
    assert_eq!(snapshot.effect, Effect::Unsent);

    host.confirm_unstarted_stop(&run).unwrap();
    assert_eq!(host.snapshot(&run).unwrap().state, RunState::Stopped);
    assert_eq!(store.write_count(&run.domain).unwrap(), 0);
}

#[test]
fn dispatched_effect_never_confirms_unstarted_stop() {
    struct Noop;
    impl Executor<Write, Outcome> for Noop {
        fn execute(&mut self, _: &Invocation<Write>) -> Option<Receipt<Outcome>> {
            None
        }
        fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Outcome>> {
            None
        }
    }

    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    let permit = host.prepare(&writer).unwrap();

    let mut noop = Noop;
    let effect = host.publish(&permit, &mut noop).unwrap();
    let Effect::InDoubt(id) = effect else {
        panic!("expected in-doubt effect");
    };
    assert_eq!(id.domain, run.domain);
    assert_eq!(id.run, run.run);
    assert_eq!(id.ordinal, 1);

    host.request_cancel(&run).unwrap();
    assert!(matches!(
        host.confirm_unstarted_stop(&run),
        Err(Error::Denied)
    ));
    let mut noop = Noop;
    let recovered = host.recover(&run, &mut noop).unwrap();
    assert!(matches!(recovered, Effect::InDoubt(_)));
    assert_eq!(host.snapshot(&run).unwrap().state, RunState::Active);

    // Without a recorded cancellation request, stop is denied too.
    let run2 = host.admit("doc-2", 0, "v2").unwrap();
    assert!(matches!(
        host.confirm_unstarted_stop(&run2),
        Err(Error::Denied)
    ));
}

#[test]
fn inspect_is_read_only_and_preserves_epoch() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("key-one", 0, "body").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "hm").unwrap();

    // Read while the host is alive: same projection, no lifecycle change.
    let observed = inspect(dir.path(), "key-one").unwrap();
    assert_eq!(observed.run, run);
    assert_eq!(observed.state, RunState::Active);
    assert_eq!(observed.comment.as_deref(), Some("hm"));
    assert_eq!(observed.effect, Effect::Unsent);

    // If inspect had bumped the epoch, these pre-read bindings would be stale.
    let permit = host.prepare(&writer).unwrap();
    assert_eq!(host.snapshot(&run).unwrap(), observed);
    assert!(matches!(
        inspect(dir.path(), "missing"),
        Err(Error::NotFound)
    ));

    let mut store = artifact_store(dir.path());
    let effect = host.publish(&permit, &mut store).unwrap();
    assert!(matches!(effect, Effect::Settled(_)));
}

#[test]
fn store_files_are_identified_by_app_header() {
    // A live journal file is not an artifact store, and survives the refusal.
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    assert!(matches!(
        ArtifactStore::open(&dir.path().join("journal.sqlite3")),
        Err(Error::Unsupported)
    ));
    assert_eq!(host.snapshot(&run).unwrap().state, RunState::Active);

    // An artifact file wearing the journal name is refused by the host too.
    let dir_artifact = tempdir();
    drop(ArtifactStore::open(&dir_artifact.path().join("journal.sqlite3")).unwrap());
    assert!(matches!(
        LocalHost::open(dir_artifact.path()),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        inspect(dir_artifact.path(), "any"),
        Err(Error::Unsupported)
    ));

    // A foreign SQLite holding objects but no store header is never claimed:
    // no tables or version are added and its contents survive untouched.
    let foreign = dir.path().join("foreign.sqlite3");
    {
        let conn = rusqlite::Connection::open(&foreign).unwrap();
        conn.execute_batch("CREATE TABLE sentinel(v TEXT); INSERT INTO sentinel VALUES ('keep');")
            .unwrap();
    }
    assert!(matches!(
        ArtifactStore::open(&foreign),
        Err(Error::Unsupported)
    ));
    let conn = rusqlite::Connection::open(&foreign).unwrap();
    let kept: String = conn
        .query_row("SELECT v FROM sentinel", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, "keep");
    let (app, version): (i64, i64) = (
        conn.query_row("PRAGMA application_id", [], |row| row.get(0))
            .unwrap(),
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap(),
    );
    assert_eq!((app, version), (0, 0));
    let gained: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'revisions')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!gained);

    // The same refusal applies to a populated unversioned journal file.
    let dir_foreign_journal = tempdir();
    let foreign_journal = dir_foreign_journal.path().join("journal.sqlite3");
    {
        let conn = rusqlite::Connection::open(&foreign_journal).unwrap();
        conn.execute_batch("CREATE TABLE sentinel(v TEXT); INSERT INTO sentinel VALUES ('keep');")
            .unwrap();
    }
    assert!(matches!(
        LocalHost::open(dir_foreign_journal.path()),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        inspect(dir_foreign_journal.path(), "k"),
        Err(Error::Unsupported)
    ));
    let conn = rusqlite::Connection::open(&foreign_journal).unwrap();
    let kept: String = conn
        .query_row("SELECT v FROM sentinel", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, "keep");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 0);
}

#[test]
fn unsupported_store_version_refuses_without_mutation() {
    let dir = tempdir();
    {
        let mut host = open_host(dir.path());
        host.admit("doc", 0, "v1").unwrap();
    }
    {
        let conn = rusqlite::Connection::open(dir.path().join("journal.sqlite3")).unwrap();
        conn.execute_batch("PRAGMA user_version = 3").unwrap();
    }
    assert!(matches!(
        inspect(dir.path(), "doc"),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        LocalHost::open(dir.path()),
        Err(Error::Unsupported)
    ));
    let conn = rusqlite::Connection::open(dir.path().join("journal.sqlite3")).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 3);
}

#[test]
fn review_comment_is_validated_and_immutable() {
    let dir = tempdir();
    let mut host = open_host(dir.path());
    let run = host.admit("doc", 0, "v1").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();

    assert!(matches!(host.comment(&reviewer, ""), Err(Error::Invalid)));
    assert!(matches!(
        host.comment(&reviewer, "   \n\t  "),
        Err(Error::Invalid)
    ));
    host.comment(&reviewer, "first review").unwrap();
    // An identical retry is inert.
    host.comment(&reviewer, "first review").unwrap();
    // A different review cannot replace the recorded one.
    assert!(matches!(
        host.comment(&reviewer, "second review"),
        Err(Error::Conflict)
    ));
    assert_eq!(
        host.snapshot(&run).unwrap().comment.as_deref(),
        Some("first review")
    );

    // A dispatch marker alone closes the review window, settled or not.
    struct Noop;
    impl Executor<Write, Outcome> for Noop {
        fn execute(&mut self, _: &Invocation<Write>) -> Option<Receipt<Outcome>> {
            None
        }
        fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Outcome>> {
            None
        }
    }
    let permit = host.prepare(&writer).unwrap();
    let mut noop = Noop;
    let effect = host.publish(&permit, &mut noop).unwrap();
    assert!(matches!(effect, Effect::InDoubt(_)));
    assert!(matches!(
        host.comment(&reviewer, "first review"),
        Err(Error::Denied)
    ));
    assert!(matches!(
        host.comment(&reviewer, "late review"),
        Err(Error::Denied)
    ));

    // A settled run rejects review as well.
    let run2 = host.admit("doc-2", 0, "v2").unwrap();
    let writer2 = host.bind(&run2, Role::Writer).unwrap();
    let reviewer2 = host.bind(&run2, Role::Reviewer).unwrap();
    host.comment(&reviewer2, "ok").unwrap();
    let permit2 = host.prepare(&writer2).unwrap();
    let mut store = artifact_store(dir.path());
    host.publish(&permit2, &mut store).unwrap();
    assert!(matches!(
        host.comment(&reviewer2, "late"),
        Err(Error::Denied)
    ));
}

const FIXTURE_ENV: &str = "ORDITELA_FIXTURE_DIR";

/// Child half of the crash fixture: commits the artifact receipt inside
/// `execute`, proves it was `Published`, then exits before the journal can
/// settle. Runs only when the parent test spawns this binary with
/// [`FIXTURE_ENV`] set; it is not itself a `#[test]`.
fn crash_child_half() {
    let root = PathBuf::from(std::env::var(FIXTURE_ENV).unwrap());
    let journal_dir = root.join("journal");
    let artifact_dir = root.join("artifacts");
    std::fs::create_dir_all(&journal_dir).unwrap();
    std::fs::create_dir_all(&artifact_dir).unwrap();

    struct CrashExec {
        store: ArtifactStore,
    }
    impl Executor<Write, Outcome> for CrashExec {
        fn execute(&mut self, operation: &Invocation<Write>) -> Option<Receipt<Outcome>> {
            let receipt = self.store.execute(operation);
            assert!(
                matches!(receipt, Some(ref r) if r.outcome == Outcome::Published(1)),
                "fixture requires a committed Published receipt"
            );
            std::process::exit(73);
        }
        fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Outcome>> {
            self.store.lookup(id)
        }
    }

    let mut host = LocalHost::open(&journal_dir).unwrap();
    let run = host.admit("crash-key", 0, "crash-body").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "ok").unwrap();
    let permit = host.prepare(&writer).unwrap();
    let mut exec = CrashExec {
        store: ArtifactStore::open(&artifact_dir.join("a.sqlite3")).unwrap(),
    };
    let _ = host.publish(&permit, &mut exec);
    unreachable!("the crashing executor must not return");
}

#[test]
fn recovery_after_executor_commit_before_settlement() {
    // With the fixture signal set this process is the crashing child.
    if std::env::var_os(FIXTURE_ENV).is_some() {
        crash_child_half();
        return;
    }

    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    let artifact_dir = dir.path().join("artifacts");
    std::fs::create_dir_all(&journal_dir).unwrap();
    std::fs::create_dir_all(&artifact_dir).unwrap();

    let status = Command::new(std::env::current_exe().unwrap())
        .arg("recovery_after_executor_commit_before_settlement")
        .arg("--exact")
        .env(FIXTURE_ENV, dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));

    // The operator surface sees the durable in-doubt marker, not a guess.
    let observed = inspect(&journal_dir, "crash-key").unwrap();
    assert!(matches!(observed.effect, Effect::InDoubt(_)));
    let run = observed.run.clone();

    // Reopen under a new epoch and reconcile by the original effect identity.
    let mut host = LocalHost::open(&journal_dir).unwrap();
    let mut store = ArtifactStore::open(&artifact_dir.join("a.sqlite3")).unwrap();
    let recovered = host.recover(&run, &mut store).unwrap();
    assert!(matches!(
        recovered,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Published(1)
    ));
    assert_eq!(host.snapshot(&run).unwrap().state, RunState::Completed);
    assert_eq!(store.write_count(&run.domain).unwrap(), 1);
    assert_eq!(
        store.read_revision(&run.domain, 1).unwrap().as_deref(),
        Some("crash-body")
    );

    // Repeated recovery is inert: same settled receipt, still one write.
    let again = host.recover(&run, &mut store).unwrap();
    assert!(matches!(again, Effect::Settled(_)));
    assert_eq!(store.write_count(&run.domain).unwrap(), 1);
}
