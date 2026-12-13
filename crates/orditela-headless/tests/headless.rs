//! Second-host end-to-end: write, review, revocation and crash recovery
//! through the `orditela-core` public API only. The headless storage
//! implementation does not depend on `orditela-local` or SQLite.
use std::path::Path;

use orditela_headless::{
    Effect, EffectId, Error, Executor, HeadlessHost, HeadlessStore, Invocation, Outcome, PUBLISH,
    REVIEW, Receipt, Rights, RunState, Write,
};

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn open_host(dir: &Path) -> HeadlessHost {
    HeadlessHost::open(dir).unwrap()
}

fn open_store(dir: &Path) -> HeadlessStore {
    HeadlessStore::open(&dir.join("artifacts.log")).unwrap()
}

/// The real executor commits, but this transport loses its reply and
/// cannot answer receipt queries — the crash window between an external
/// commit and journal settlement.
struct LostReply<'a>(&'a mut HeadlessStore);

impl Executor<Write, Outcome> for LostReply<'_> {
    fn execute(&mut self, op: &Invocation<Write>) -> Option<Receipt<Outcome>> {
        let _ = self.0.execute(op);
        None
    }

    fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Outcome>> {
        None
    }
}

#[test]
fn write_review_revoke_recover_end_to_end() {
    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir(&journal_dir).unwrap();

    let mut host = open_host(&journal_dir);
    let mut store = open_store(&journal_dir);

    // Write: the two-person rule admits dispatch only after a review by
    // an identity other than the proposer.
    let run = host.admit("doc", "ivy", 0, "v1").unwrap();
    let ivy = host.bind(&run, "ivy", REVIEW | PUBLISH).unwrap();
    assert!(matches!(host.comment(&ivy, "self"), Err(Error::Denied)));
    let blair = host.bind(&run, "blair", REVIEW).unwrap();
    assert_eq!(host.proposal(&blair).unwrap(), "v1");
    host.comment(&blair, "approved").unwrap();
    // A review-only delegate cannot mint a dispatch candidate.
    assert!(matches!(host.prepare(&blair), Err(Error::Denied)));
    let permit = host.prepare(&ivy).unwrap();
    let effect = host.publish(&permit, &mut store).unwrap();
    assert!(matches!(
        effect,
        Effect::Settled(ref receipt) if receipt.outcome == Outcome::Published(1)
    ));
    let snap = host.snapshot(&run).unwrap();
    assert_eq!(snap.state, RunState::Completed);
    assert_eq!(snap.review.unwrap().reviewer, "blair");
    assert_eq!(
        store.read_revision("doc", 1).unwrap().as_deref(),
        Some("v1")
    );

    // Revoke: a permit minted before revocation dies with the generation.
    let run2 = host.admit("doc2", "ivy", 0, "never publish").unwrap();
    let reviewer2 = host.bind(&run2, "blair", REVIEW).unwrap();
    host.comment(&reviewer2, "ok").unwrap();
    let writer2 = host.bind(&run2, "ivy", PUBLISH).unwrap();
    let stale = host.prepare(&writer2).unwrap();
    host.revoke(&run2).unwrap();
    assert!(matches!(
        host.publish(&stale, &mut store),
        Err(Error::Denied)
    ));
    assert_eq!(store.write_count("doc2"), 0);

    // Crash between the external commit and journal settlement: the reply
    // is lost, the write is not. Reopen under a new owner epoch and
    // reconcile by the original effect identity — exactly once.
    let run3 = host.admit("doc3", "ivy", 0, "v3").unwrap();
    let reviewer3 = host.bind(&run3, "blair", REVIEW).unwrap();
    host.comment(&reviewer3, "ok").unwrap();
    let writer3 = host.bind(&run3, "ivy", PUBLISH).unwrap();
    let permit3 = host.prepare(&writer3).unwrap();
    let uncertain = host.publish(&permit3, &mut LostReply(&mut store)).unwrap();
    let Effect::InDoubt(original) = uncertain else {
        panic!("one unacknowledged commit must stay in doubt")
    };
    assert_eq!(store.write_count("doc3"), 1);
    drop(host);
    drop(store);

    let mut host = open_host(&journal_dir);
    let mut store = open_store(&journal_dir);
    // Handles and permits bound under the previous epoch are stale.
    assert!(matches!(
        host.publish(&permit3, &mut store),
        Err(Error::Stale)
    ));
    assert!(matches!(host.proposal(&writer3), Err(Error::Stale)));
    let recovered = host.recover(&run3, &mut store).unwrap();
    assert!(matches!(
        recovered,
        Effect::Settled(ref receipt) if receipt.id == original && receipt.outcome == Outcome::Published(1)
    ));
    let again = host.recover(&run3, &mut store).unwrap();
    assert_eq!(again, recovered);
    assert_eq!(store.write_count("doc3"), 1);
    assert_eq!(host.snapshot(&run3).unwrap().state, RunState::Completed);
}

#[test]
fn capability_derivation_narrows_and_revocation_kills_subtree() {
    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir(&journal_dir).unwrap();
    let mut host = open_host(&journal_dir);
    let run = host.admit("doc", "ivy", 0, "v1").unwrap();

    let ivy = host.bind(&run, "ivy", REVIEW | PUBLISH).unwrap();
    // Attenuation never widens.
    assert!(host.derive(&ivy, Rights(0b100)).is_err());
    let review_only = host.derive(&ivy, REVIEW).unwrap();
    // A narrowed delegate keeps identity but loses the publish right.
    assert!(matches!(host.prepare(&review_only), Err(Error::Denied)));

    // Revoking the parent kills the derived subtree at one boundary.
    host.revoke_capability(&ivy).unwrap();
    assert!(matches!(host.prepare(&ivy), Err(Error::Denied)));
    assert!(matches!(host.prepare(&review_only), Err(Error::Denied)));
    assert!(host.derive(&ivy, REVIEW).is_err());
}

#[test]
fn review_is_immutable_and_closes_at_dispatch() {
    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir(&journal_dir).unwrap();
    let mut host = open_host(&journal_dir);
    let mut store = open_store(&journal_dir);

    let run = host.admit("doc", "ivy", 0, "v1").unwrap();
    let blair = host.bind(&run, "blair", REVIEW).unwrap();
    assert!(matches!(host.comment(&blair, ""), Err(Error::Invalid)));
    host.comment(&blair, "first").unwrap();
    host.comment(&blair, "first").unwrap(); // identical retry is inert
    assert!(matches!(
        host.comment(&blair, "changed"),
        Err(Error::Conflict)
    ));

    let ivy = host.bind(&run, "ivy", PUBLISH).unwrap();
    let permit = host.prepare(&ivy).unwrap();
    let effect = host.publish(&permit, &mut store).unwrap();
    assert!(matches!(effect, Effect::Settled(_)));
    // Once a marker exists the review window is closed.
    assert!(matches!(host.comment(&blair, "first"), Err(Error::Denied)));
}

#[test]
fn cancel_blocks_dispatch_and_unstarted_stop_confirms() {
    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir(&journal_dir).unwrap();
    let mut host = open_host(&journal_dir);
    let mut store = open_store(&journal_dir);

    let run = host.admit("doc", "ivy", 0, "v1").unwrap();
    let blair = host.bind(&run, "blair", REVIEW).unwrap();
    host.comment(&blair, "ok").unwrap();
    let ivy = host.bind(&run, "ivy", PUBLISH).unwrap();
    let permit = host.prepare(&ivy).unwrap();

    host.request_cancel(&run).unwrap();
    assert!(matches!(
        host.publish(&permit, &mut store),
        Err(Error::Denied)
    ));
    assert_eq!(store.write_count("doc"), 0);
    host.confirm_unstarted_stop(&run).unwrap();
    assert_eq!(host.snapshot(&run).unwrap().state, RunState::Stopped);
}

#[test]
fn busy_lock_and_foreign_store_refuse() {
    let dir = tempdir();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir(&journal_dir).unwrap();
    let host = open_host(&journal_dir);
    assert!(matches!(HeadlessHost::open(&journal_dir), Err(Error::Busy)));
    drop(host);
    assert!(HeadlessHost::open(&journal_dir).is_ok());

    // A file that is not this family is refused before mutation.
    let foreign = dir.path().join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    std::fs::write(foreign.join("journal.log"), "something else\n").unwrap();
    assert!(matches!(
        HeadlessHost::open(&foreign),
        Err(Error::Unsupported)
    ));
    assert_eq!(
        std::fs::read_to_string(foreign.join("journal.log")).unwrap(),
        "something else\n"
    );

    // The journal is not an artifact store either.
    assert!(matches!(
        HeadlessStore::open(&journal_dir.join("journal.log")),
        Err(Error::Unsupported)
    ));
}
