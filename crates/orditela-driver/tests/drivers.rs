//! Driver conformance corpus: both wire dialects run the identical
//! scenarios — version and capability negotiation, conservative handling
//! of unprovable terminal states, and in-doubt recovery by the original
//! effect identity. The fixture child is the `driver_fixture` binary
//! selected by `ORDITELA_DRIVER_FIXTURE`; its side effects are
//! file writes the parent counts as the external oracle.
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Command;

use orditela_core::{
    Cancellation, Effect, EffectId, Executor, Invocation, Ledger, Lifecycle, Receipt, Reservation,
    Status, reconcile, submit,
};
use orditela_driver::wire::{Binary, Line, Request};
use orditela_driver::{Call, Driver, Negotiate, ProcessDriver, Wire};

const FIXTURE_ENV: &str = "ORDITELA_DRIVER_FIXTURE";
const WRITES: &str = "writes.log";

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// External side-effect oracle: lines the fixture committed to `writes.log`.
fn writes(dir: &Path) -> usize {
    match std::fs::read_to_string(dir.join(WRITES)) {
        Ok(text) => text.lines().count(),
        Err(_) => 0,
    }
}

/// The standalone fixture executable, a package binary Cargo guarantees
/// is built before these tests link and locates by `CARGO_BIN_EXE`.
fn fixture_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_driver_fixture"))
}

/// Spawn a fixture child speaking dialect `W` in `mode` against `dir`.
fn spawn_driver<W: Wire>(dir: &Path, mode: &str) -> Result<ProcessDriver<W>, Negotiate> {
    let mut command = Command::new(fixture_binary());
    command.env(FIXTURE_ENV, format!("{}:{mode}:{}", W::NAME, dir.display()));
    ProcessDriver::<W>::spawn(command)
}

/// Minimal in-memory ledger for driving `submit`/`reconcile`.
#[derive(Debug)]
struct Denied;

struct Permit {
    run: i64,
}

struct MemLedger {
    lifecycle: Lifecycle,
    effect: Option<(EffectId, Option<Vec<u8>>)>,
}

impl MemLedger {
    fn new() -> Self {
        Self {
            lifecycle: Lifecycle::Active,
            effect: None,
        }
    }

    fn effect(&self) -> Effect<Vec<u8>> {
        match &self.effect {
            None => Effect::Unsent,
            Some((id, outcome)) => match outcome {
                Some(outcome) => Effect::Settled(Receipt {
                    id: id.clone(),
                    outcome: outcome.clone(),
                }),
                None => Effect::InDoubt(id.clone()),
            },
        }
    }
}

impl Ledger for MemLedger {
    type Permit = Permit;
    type Run = i64;
    type Payload = Call;
    type Outcome = Vec<u8>;
    type Error = Denied;

    fn reserve(&mut self, permit: &Permit) -> Result<Reservation<Call, Vec<u8>>, Denied> {
        if let Some((id, outcome)) = &self.effect {
            let effect = match outcome {
                Some(outcome) => Effect::Settled(Receipt {
                    id: id.clone(),
                    outcome: outcome.clone(),
                }),
                None => Effect::InDoubt(id.clone()),
            };
            return Ok(Reservation::Existing(effect));
        }
        let id = EffectId {
            domain: "drv".to_owned(),
            run: permit.run,
            attempt: 1,
            ordinal: 1,
        };
        self.effect = Some((id.clone(), None));
        Ok(Reservation::Dispatch(Invocation {
            id,
            payload: Call {
                kind: "publish".to_owned(),
                payload: b"v1".to_vec(),
            },
        }))
    }

    fn status(&self, _run: &i64) -> Result<Status<Vec<u8>>, Denied> {
        Ok(Status {
            lifecycle: self.lifecycle,
            cancellation: Cancellation::None,
            effect: self.effect(),
        })
    }

    fn settle(&mut self, receipt: &Receipt<Vec<u8>>) -> Result<(), Denied> {
        match &mut self.effect {
            Some((id, slot)) if *id == receipt.id => {
                *slot = Some(receipt.outcome.clone());
                self.lifecycle = Lifecycle::Completed;
                Ok(())
            }
            _ => Err(Denied),
        }
    }
}

/// Both dialects agree on version 1 and the required capability set, and
/// negotiation itself performs no side effect.
fn negotiate<W: Wire>() {
    let dir = tempdir();
    let driver = spawn_driver::<W>(dir.path(), "ok").unwrap();
    assert_eq!(driver.session().version, W::VERSION);
    for cap in orditela_driver::REQUIRED {
        assert!(driver.session().capabilities.contains(*cap));
    }
    assert_eq!(writes(dir.path()), 0);
}

/// Every refusal shape fails closed before the first side effect.
fn refuse_closed<W: Wire>() {
    for (mode, expect) in [
        ("refuse", Negotiate::Refused),
        ("v2", Negotiate::Version),
        ("partial", Negotiate::Capability),
    ] {
        let dir = tempdir();
        assert_eq!(
            spawn_driver::<W>(dir.path(), mode).err(),
            Some(expect),
            "mode {mode}"
        );
        assert_eq!(writes(dir.path()), 0, "mode {mode} must not dispatch");
    }
}

/// A clean session executes under the original identity and answers
/// read-only receipt lookup.
fn execute_and_lookup<W: Wire>() {
    let dir = tempdir();
    let mut driver = spawn_driver::<W>(dir.path(), "ok").unwrap();
    let id = EffectId {
        domain: "drv".to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };
    let operation = Invocation {
        id: id.clone(),
        payload: Call {
            kind: "publish".to_owned(),
            payload: b"v1".to_vec(),
        },
    };
    let receipt = driver.execute(&operation).unwrap();
    assert_eq!(receipt.id, id);
    assert_eq!(receipt.outcome, b"committed");
    assert_eq!(writes(dir.path()), 1);

    let found = driver.lookup(&id).unwrap();
    assert_eq!(found.outcome, b"committed");
    let foreign = EffectId {
        domain: "drv".to_owned(),
        run: 9,
        attempt: 1,
        ordinal: 1,
    };
    assert!(driver.lookup(&foreign).is_none());
    assert_eq!(writes(dir.path()), 1);
}

/// An unknown stop reason is never rewritten to success: the commit is
/// real, the outcome stays in doubt, and the original receipt settles it.
fn unknown_stop_is_doubt<W: Wire>() {
    let dir = tempdir();
    let mut ledger = MemLedger::new();
    let permit = Permit { run: 1 };
    let mut driver = spawn_driver::<W>(dir.path(), "unknown-stop").unwrap();
    let effect = submit(&mut ledger, &mut driver, &permit).unwrap();
    let Effect::InDoubt(original) = effect else {
        panic!("an unprovable stop must stay in doubt, never success")
    };
    assert_eq!(writes(dir.path()), 1);

    let mut reconnected = spawn_driver::<W>(dir.path(), "ok").unwrap();
    let settled = reconcile(&mut ledger, &mut reconnected, &1).unwrap();
    assert!(matches!(
        settled,
        Effect::Settled(ref receipt) if receipt.id == original && receipt.outcome == b"committed"
    ));
    assert_eq!(writes(dir.path()), 1);
}

/// A lost reply leaves the committed effect in doubt; the receipt answers
/// by the original identity and nothing executes twice.
fn lost_reply_recovers<W: Wire>() {
    let dir = tempdir();
    let mut ledger = MemLedger::new();
    let permit = Permit { run: 1 };
    let mut driver = spawn_driver::<W>(dir.path(), "lost").unwrap();
    let effect = submit(&mut ledger, &mut driver, &permit).unwrap();
    let Effect::InDoubt(ref original) = effect else {
        panic!("a lost reply must stay in doubt")
    };
    assert_eq!(writes(dir.path()), 1);

    // A repeat submit returns the marker; nothing dispatches again.
    let mut dead = spawn_driver::<W>(dir.path(), "ok").unwrap();
    assert_eq!(submit(&mut ledger, &mut dead, &permit).unwrap(), effect);
    assert_eq!(writes(dir.path()), 1);

    let mut reconnected = spawn_driver::<W>(dir.path(), "ok").unwrap();
    let settled = reconcile(&mut ledger, &mut reconnected, &1).unwrap();
    assert!(matches!(
        settled,
        Effect::Settled(ref receipt) if receipt.id == *original
    ));
    assert_eq!(writes(dir.path()), 1);
}

/// A reply whose identity does not match the perform is unproven —
/// never attributed as success — and the true receipt still settles.
fn mismatched_identity_is_doubt<W: Wire>() {
    let dir = tempdir();
    let mut ledger = MemLedger::new();
    let permit = Permit { run: 1 };
    let mut driver = spawn_driver::<W>(dir.path(), "wrong-id").unwrap();
    let effect = submit(&mut ledger, &mut driver, &permit).unwrap();
    assert!(matches!(effect, Effect::InDoubt(_)));
    assert_eq!(writes(dir.path()), 1);

    let mut reconnected = spawn_driver::<W>(dir.path(), "ok").unwrap();
    assert!(matches!(
        reconcile(&mut ledger, &mut reconnected, &1).unwrap(),
        Effect::Settled(_)
    ));
    assert_eq!(writes(dir.path()), 1);
}

/// A package for the fixture at `generation`, speaking `W` in `mode`
/// against `dir`.
fn fixture_package<W: Wire>(generation: u64, dir: &Path, mode: &str) -> orditela_driver::Package {
    let mut package = orditela_driver::Package::new(generation, fixture_binary());
    package.env(FIXTURE_ENV, format!("{}:{mode}:{}", W::NAME, dir.display()));
    package
}

/// A constrained driver package replacement mid-flight: the in-flight
/// `InDoubt` effect keeps its original `EffectId`, the replacement
/// generation's read-only lookup settles it, and the external write is
/// never re-performed — the oracle stays at exactly one commit.
fn replaced_package_settles_in_doubt_by_original_identity<W: Wire>() {
    let dir = tempdir();
    let mut ledger = MemLedger::new();
    let permit = Permit { run: 1 };

    // Generation 1 commits the external write, then loses the reply.
    let mut catalog =
        orditela_driver::Catalog::<W>::new(fixture_package::<W>(1, dir.path(), "lost"));
    let mut first = catalog.open().unwrap();
    let effect = submit(&mut ledger, &mut first, &permit).unwrap();
    let Effect::InDoubt(ref original) = effect else {
        panic!("a lost reply must stay in doubt")
    };
    assert_eq!(writes(dir.path()), 1);
    drop(first); // the generation-1 session ends with the package swap.

    // The package is replaced while the effect is still in doubt.
    assert_eq!(
        catalog.replace(fixture_package::<W>(2, dir.path(), "ok")),
        1
    );
    assert_eq!(catalog.generation(), 2);

    // The replacement session reconciles by the original `EffectId`:
    // lookup finds the recorded receipt — never a second perform.
    let mut second = catalog.open().unwrap();
    let settled = reconcile(&mut ledger, &mut second, &1).unwrap();
    assert!(
        matches!(settled, Effect::Settled(ref receipt) if receipt.id == *original),
        "the original effect identity must settle, not re-dispatch"
    );
    assert_eq!(writes(dir.path()), 1);
}

#[test]
fn line_negotiation_agrees_version_and_capabilities() {
    negotiate::<Line>()
}

#[test]
fn binary_negotiation_agrees_version_and_capabilities() {
    negotiate::<Binary>()
}

#[test]
fn line_negotiation_refuses_without_side_effects() {
    refuse_closed::<Line>()
}

#[test]
fn binary_negotiation_refuses_without_side_effects() {
    refuse_closed::<Binary>()
}

#[test]
fn line_execute_and_lookup() {
    execute_and_lookup::<Line>()
}

#[test]
fn binary_execute_and_lookup() {
    execute_and_lookup::<Binary>()
}

#[test]
fn line_unknown_stop_reason_is_doubt_not_success() {
    unknown_stop_is_doubt::<Line>()
}

#[test]
fn binary_unknown_stop_reason_is_doubt_not_success() {
    unknown_stop_is_doubt::<Binary>()
}

#[test]
fn line_lost_reply_recovers_by_original_identity() {
    lost_reply_recovers::<Line>()
}

#[test]
fn binary_lost_reply_recovers_by_original_identity() {
    lost_reply_recovers::<Binary>()
}

#[test]
fn line_mismatched_identity_is_doubt() {
    mismatched_identity_is_doubt::<Line>()
}

#[test]
fn binary_mismatched_identity_is_doubt() {
    mismatched_identity_is_doubt::<Binary>()
}

#[test]
fn line_package_replacement_settles_in_doubt_by_original_identity() {
    replaced_package_settles_in_doubt_by_original_identity::<Line>()
}

#[test]
fn binary_package_replacement_settles_in_doubt_by_original_identity() {
    replaced_package_settles_in_doubt_by_original_identity::<Binary>()
}

/// The wire schema is pinned: a `Perform` carries exactly the scalars and
/// byte fields — nowhere for a host credential, permit or ledger row to
/// hide.
#[test]
fn wire_frame_carries_only_scalars_and_bytes() {
    let request = Request::Perform {
        run: 7,
        attempt: 3,
        ordinal: 1,
        kind: "publish".to_owned(),
        payload: b"body".to_vec(),
    };

    let mut line = Vec::new();
    Line::write_request(&mut line, &request).unwrap();
    let kind_hex = "7075626c697368";
    let payload_hex = "626f6479";
    assert_eq!(
        String::from_utf8(line.clone()).unwrap(),
        format!("PERFORM 7 3 1 {kind_hex} {payload_hex}\n")
    );
    let mut cursor = BufReader::new(&line[..]);
    assert_eq!(
        Line::read_request(&mut cursor).unwrap(),
        Some(request.clone())
    );

    let mut frame = Vec::new();
    Binary::write_request(&mut frame, &request).unwrap();
    let mut cursor = BufReader::new(&frame[..]);
    assert_eq!(Binary::read_request(&mut cursor).unwrap(), Some(request));
}
