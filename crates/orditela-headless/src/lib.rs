//! Independent second reference host: headless, no SQLite, no shared code
//! with `orditela-local`. One append-only record log is the durable WAL,
//! replayed at open behind an OS file lock. Its own policy is the
//! two-person rule: a proposal must be reviewed by an identity other than
//! its proposer before a dispatch candidate is minted. Participants hold
//! rights-delegated capability handles; `derive` narrows, `revoke` retires
//! a subtree, and a per-run grant generation fences stale permits at the
//! same serialization point that admits dispatch.
#![forbid(unsafe_code)]

mod runtime;
mod store;
mod wal;

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use orditela_core::{Authority, Cancellation, Fence, Ledger, Lifecycle, Reservation, Status};

pub use orditela_core::{Cas, Effect, EffectId, Executor, Invocation, Receipt, Rights, Verdict};
pub use store::HeadlessStore;

/// The delegable review right: the holder may record the approval comment.
pub const REVIEW: Rights = Rights(0b01);
/// The delegable publish right: the holder may mint a dispatch candidate.
pub const PUBLISH: Rights = Rights(0b10);

const JOURNAL_NAME: &str = "journal.log";
const LOCK_NAME: &str = "host.lock";
const JOURNAL_MAGIC: &str = "headless-journal 1";

/// Result alias for every host operation; storage failures collapse to
/// [`Error::Store`] so driver text and host paths never reach callers.
pub type Result<T> = std::result::Result<T, Error>;

/// Host refusal and storage failure. Unit variants only; no payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Current authority, review, grant or run state does not admit the call.
    Denied,
    /// The bound identity belongs to a foreign or superseded owner epoch.
    Stale,
    /// Immutable input, receipt or record contradicts the recorded fact.
    Conflict,
    /// Another live host owns this directory.
    Busy,
    /// The referenced run, capability or revision does not exist.
    NotFound,
    /// Caller input violates the admission contract.
    Invalid,
    /// The file is not a store of this family; nothing was mutated.
    Unsupported,
    /// A storage operation failed; detail is deliberately withheld.
    Store,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Denied => "operation denied by current authority",
            Error::Stale => "bound identity is stale for the current owner",
            Error::Conflict => "conflicting immutable input or receipt",
            Error::Busy => "another host owns this directory",
            Error::NotFound => "referenced run, capability or artifact does not exist",
            Error::Invalid => "invalid input",
            Error::Unsupported => "file is not a store of this family",
            Error::Store => "storage operation failed",
        })
    }
}

impl std::error::Error for Error {}

/// Durable identity of one admitted run inside its authority domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunId {
    pub domain: String,
    pub run: i64,
}

/// Authoritative outcome reported by the artifact executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Published(i64),
    Conflict(i64),
}

fn outcome_kind_value(outcome: &Outcome) -> (&'static str, i64) {
    match outcome {
        Outcome::Published(revision) => ("published", *revision),
        Outcome::Conflict(revision) => ("conflict", *revision),
    }
}

fn outcome_from(kind: &str, value: i64) -> Result<Outcome> {
    match kind {
        "published" if value > 0 => Ok(Outcome::Published(value)),
        "conflict" if value >= 0 => Ok(Outcome::Conflict(value)),
        _ => Err(Error::Store),
    }
}

/// Run lifecycle as recorded by the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunState {
    Active,
    Completed,
    Failed,
    Stopped,
}

/// Conditional artifact write carried by the single effect of a run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Write {
    pub artifact: String,
    pub expected: i64,
    pub body: String,
}

/// The recorded approval: which identity reviewed and what it recorded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Review {
    pub reviewer: String,
    pub text: String,
}

/// Read-only projection of one run; observation has no lifecycle effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub run: RunId,
    pub state: RunState,
    pub cancel_requested: bool,
    pub effect: Effect<Outcome>,
    pub review: Option<Review>,
}

/// Opaque participant capability minted by [`HeadlessHost::bind`] or
/// [`Authority::derive`]. Bound to run, owner epoch, identity and the
/// rights it was delegated; never caller-constructible.
#[derive(Debug)]
pub struct Handle {
    id: u64,
    epoch: i64,
}

/// Opaque dispatch candidate minted by [`Authority::issue`] through
/// [`HeadlessHost::prepare`]. Bound to run, capability, grant generation
/// and the owner's fencing token; never caller-constructible.
#[derive(Debug)]
pub struct Permit {
    run: RunId,
    cap: u64,
    generation: i64,
    fence: Fence,
}

struct CapRow {
    run: i64,
    identity: String,
    rights: Rights,
    parent: Option<u64>,
    dead: bool,
}

struct EffectRow {
    attempt: i64,
    ordinal: i64,
    outcome: Option<Outcome>,
}

struct RunRow {
    key: String,
    proposer: String,
    expected: i64,
    body: String,
    state: RunState,
    cancel_requested: bool,
    revoked: bool,
    grant_generation: i64,
    review: Option<Review>,
    effect: Option<EffectRow>,
}

/// The broker behind [`HeadlessHost`]: replayed WAL state plus the
/// volatile capability table. Revocation, ownership and dispatch
/// admission serialize at this one boundary.
struct Broker {
    log: wal::Log,
    cells: BTreeMap<String, (u64, Vec<u8>)>,
    domain: String,
    epoch: i64,
    runs: BTreeMap<i64, RunRow>,
    keys: BTreeMap<String, i64>,
    caps: BTreeMap<u64, CapRow>,
    next_cap: u64,
}

impl Broker {
    /// Every durable mutation records first, then mutates memory.
    fn record(&mut self, record: &str) -> Result<()> {
        self.log.append(record)
    }

    /// A handle lives while neither it nor any ancestor slot is dead.
    fn live(&self, id: u64) -> bool {
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            match self.caps.get(&current) {
                Some(row) if !row.dead => cursor = row.parent,
                _ => return false,
            }
        }
        true
    }

    /// This host's admissibility rule — the two-person rule: active,
    /// reviewed by an identity other than the proposer, not revoked and
    /// not asked to cancel.
    fn admissible(row: &RunRow) -> bool {
        row.state == RunState::Active
            && !row.revoked
            && row.review.is_some()
            && !row.cancel_requested
    }

    fn run_row(&self, run: &RunId) -> Result<&RunRow> {
        if run.domain != self.domain {
            return Err(Error::Stale);
        }
        self.runs.get(&run.run).ok_or(Error::NotFound)
    }

    fn effect_of(row: &RunRow, domain: &str, run: i64) -> Effect<Outcome> {
        match &row.effect {
            None => Effect::Unsent,
            Some(effect) => {
                let id = EffectId {
                    domain: domain.to_owned(),
                    run,
                    attempt: effect.attempt,
                    ordinal: effect.ordinal,
                };
                match &effect.outcome {
                    Some(outcome) => Effect::Settled(Receipt {
                        id,
                        outcome: outcome.clone(),
                    }),
                    None => Effect::InDoubt(id),
                }
            }
        }
    }

    /// Replay committed records into the broker's state maps. The first
    /// record must be this family's magic; anything else refuses as
    /// [`Error::Unsupported`], and malformed records after it are
    /// corruption.
    fn replay(&mut self, records: &[String]) -> Result<()> {
        match records.first().map(String::as_str) {
            Some(JOURNAL_MAGIC) => {}
            _ => return Err(Error::Unsupported),
        }
        let mut domain_seen = false;
        for line in &records[1..] {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts.as_slice() {
                ["sdk1", key, revision, value] if domain_seen => {
                    self.replay_cell(key, revision, value)?;
                }
                ["domain", domain] => {
                    self.domain = wal::unhex(domain).ok_or(Error::Store)?;
                    domain_seen = true;
                }
                ["open", epoch] => {
                    self.epoch = epoch.parse::<i64>().map_err(|_| Error::Store)?;
                }
                ["admit", run, key, proposer, expected, body] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let key = wal::unhex(key).ok_or(Error::Store)?;
                    let proposer = wal::unhex(proposer).ok_or(Error::Store)?;
                    let expected = expected.parse::<i64>().map_err(|_| Error::Store)?;
                    let body = wal::unhex(body).ok_or(Error::Store)?;
                    self.runs.insert(
                        run,
                        RunRow {
                            key: key.clone(),
                            proposer,
                            expected,
                            body,
                            state: RunState::Active,
                            cancel_requested: false,
                            revoked: false,
                            grant_generation: 0,
                            review: None,
                            effect: None,
                        },
                    );
                    self.keys.insert(key, run);
                }
                ["review", run, reviewer, text] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let reviewer = wal::unhex(reviewer).ok_or(Error::Store)?;
                    let text = wal::unhex(text).ok_or(Error::Store)?;
                    self.runs.get_mut(&run).ok_or(Error::Store)?.review =
                        Some(Review { reviewer, text });
                }
                ["revoke", run] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let row = self.runs.get_mut(&run).ok_or(Error::Store)?;
                    row.revoked = true;
                    row.grant_generation += 1;
                }
                ["cancel", run] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    self.runs
                        .get_mut(&run)
                        .ok_or(Error::Store)?
                        .cancel_requested = true;
                }
                ["stop", run] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    self.runs.get_mut(&run).ok_or(Error::Store)?.state = RunState::Stopped;
                }
                ["marker", run, attempt, ordinal] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let attempt = attempt.parse::<i64>().map_err(|_| Error::Store)?;
                    let ordinal = ordinal.parse::<i64>().map_err(|_| Error::Store)?;
                    self.runs.get_mut(&run).ok_or(Error::Store)?.effect = Some(EffectRow {
                        attempt,
                        ordinal,
                        outcome: None,
                    });
                }
                ["settle", run, _attempt, _ordinal, kind, value] => {
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let value = value.parse::<i64>().map_err(|_| Error::Store)?;
                    let outcome = outcome_from(kind, value)?;
                    let row = self.runs.get_mut(&run).ok_or(Error::Store)?;
                    let effect = row.effect.as_mut().ok_or(Error::Store)?;
                    effect.outcome = Some(outcome.clone());
                    row.state = match outcome {
                        Outcome::Published(_) => RunState::Completed,
                        Outcome::Conflict(_) => RunState::Failed,
                    };
                }
                _ => return Err(Error::Store),
            }
        }
        if !domain_seen || self.domain.is_empty() {
            return Err(Error::Store);
        }
        Ok(())
    }
}

impl Authority for Broker {
    type Cap = Handle;
    type Permit = Permit;
    type Run = RunId;
    type Error = Error;

    /// Attenuation may only remove bits the parent actually holds.
    fn derive(&mut self, parent: &Handle, rights: Rights) -> Result<Handle> {
        if parent.epoch != self.epoch {
            return Err(Error::Stale);
        }
        let row = self.caps.get(&parent.id).ok_or(Error::Denied)?;
        if row.dead || !row.rights.covers(rights) {
            return Err(Error::Denied);
        }
        self.next_cap += 1;
        self.caps.insert(
            self.next_cap,
            CapRow {
                run: row.run,
                identity: row.identity.clone(),
                rights,
                parent: Some(parent.id),
                dead: false,
            },
        );
        Ok(Handle {
            id: self.next_cap,
            epoch: self.epoch,
        })
    }

    /// Kill this slot; every derived handle dies with it at `live`.
    fn revoke(&mut self, cap: &Handle) -> Result<()> {
        if cap.epoch != self.epoch {
            return Err(Error::Stale);
        }
        let row = self.caps.get_mut(&cap.id).ok_or(Error::Denied)?;
        row.dead = true;
        Ok(())
    }

    /// A dispatch candidate exists only for a live handle holding
    /// [`PUBLISH`] on an admissible run under the live grant generation.
    /// Revoked or superseded grants are refused, never queued.
    fn issue(&mut self, cap: &Handle, run: &RunId, fence: Fence) -> Result<Permit> {
        if cap.epoch != self.epoch {
            return Err(Error::Stale);
        }
        let row = self.run_row(run)?;
        let cap_row = self.caps.get(&cap.id).ok_or(Error::Denied)?;
        if cap_row.run != run.run || !cap_row.rights.covers(PUBLISH) {
            return Err(Error::Denied);
        }
        if !self.live(cap.id) || !Self::admissible(row) {
            return Err(Error::Denied);
        }
        Ok(Permit {
            run: run.clone(),
            cap: cap.id,
            generation: row.grant_generation,
            fence,
        })
    }
}

impl Ledger for Broker {
    type Permit = Permit;
    type Run = RunId;
    type Payload = Write;
    type Outcome = Outcome;
    type Error = Error;

    /// Order revocation, ownership and dispatch admission at one boundary.
    /// An existing marker is reported, never dispatched again; a fresh
    /// marker is durable before `Dispatch` is returned.
    fn reserve(&mut self, permit: &Permit) -> Result<Reservation<Write, Outcome>> {
        if permit.run.domain != self.domain || permit.fence.owner_epoch != self.epoch {
            return Err(Error::Stale);
        }
        if !self.live(permit.cap) {
            return Err(Error::Denied);
        }
        let row = self.runs.get(&permit.run.run).ok_or(Error::NotFound)?;
        if row.effect.is_some() {
            return Ok(Reservation::Existing(Self::effect_of(
                row,
                &self.domain,
                permit.run.run,
            )));
        }
        if !Self::admissible(row) || row.grant_generation != permit.generation {
            return Err(Error::Denied);
        }
        let id = EffectId {
            domain: self.domain.clone(),
            run: permit.run.run,
            attempt: self.epoch,
            ordinal: 1,
        };
        let payload = Write {
            artifact: row.key.clone(),
            expected: row.expected,
            body: row.body.clone(),
        };
        self.record(&format!("marker {} {} {}", id.run, id.attempt, id.ordinal))?;
        self.runs
            .get_mut(&permit.run.run)
            .ok_or(Error::NotFound)?
            .effect = Some(EffectRow {
            attempt: id.attempt,
            ordinal: id.ordinal,
            outcome: None,
        });
        Ok(Reservation::Dispatch(Invocation { id, payload }))
    }

    /// One consistent durable read; observing it mutates nothing.
    fn status(&self, run: &RunId) -> Result<Status<Outcome>> {
        let row = self.run_row(run)?;
        Ok(Status {
            lifecycle: match row.state {
                RunState::Active => Lifecycle::Active,
                RunState::Completed => Lifecycle::Completed,
                RunState::Failed => Lifecycle::Failed,
                RunState::Stopped => Lifecycle::Stopped,
            },
            cancellation: if row.cancel_requested {
                Cancellation::Requested
            } else {
                Cancellation::None
            },
            effect: Self::effect_of(row, &run.domain, run.run),
        })
    }

    /// Settle only on the full original effect identity. The same receipt
    /// is inert; contradictory evidence cannot mutate the record.
    fn settle(&mut self, receipt: &Receipt<Outcome>) -> Result<()> {
        let row = self.run_row(&RunId {
            domain: receipt.id.domain.clone(),
            run: receipt.id.run,
        })?;
        let stored = row.effect.as_ref().ok_or(Error::NotFound)?;
        let original = EffectId {
            domain: receipt.id.domain.clone(),
            run: receipt.id.run,
            attempt: stored.attempt,
            ordinal: stored.ordinal,
        };
        if receipt.id != original {
            return Err(Error::Conflict);
        }
        if let Some(existing) = &stored.outcome {
            if *existing == receipt.outcome {
                return Ok(());
            }
            return Err(Error::Conflict);
        }
        let (kind, value) = outcome_kind_value(&receipt.outcome);
        outcome_from(kind, value)?;
        self.record(&format!(
            "settle {} {} {} {} {}",
            receipt.id.run, stored.attempt, stored.ordinal, kind, value
        ))?;
        let row = self.runs.get_mut(&receipt.id.run).ok_or(Error::NotFound)?;
        row.effect.as_mut().ok_or(Error::NotFound)?.outcome = Some(receipt.outcome.clone());
        row.state = match receipt.outcome {
            Outcome::Published(_) => RunState::Completed,
            Outcome::Conflict(_) => RunState::Failed,
        };
        Ok(())
    }
}

/// The trusted second host: one owner per directory, holding the journal
/// log and the OS lock for its whole lifetime. Dropping it releases the
/// lock and fences every handle and permit it issued.
pub struct HeadlessHost {
    broker: Broker,
    _lock: File,
}

impl HeadlessHost {
    /// Open the trusted existing private directory `dir`. The OS lock is
    /// taken before any ownership change; the durable domain is created
    /// once and the owner epoch incremented on every open. Returns
    /// [`Error::Busy`] without mutation while another host holds the lock.
    pub fn open(dir: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(dir).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Error::NotFound
            } else {
                Error::Store
            }
        })?;
        if !metadata.is_dir() {
            return Err(Error::Invalid);
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK_NAME))
            .map_err(|_| Error::Store)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Error::Busy,
            _ => Error::Store,
        })?;

        let (log, records) = wal::open(&dir.join(JOURNAL_NAME))?;
        let mut broker = Broker {
            log,
            cells: BTreeMap::new(),
            domain: String::new(),
            epoch: 0,
            runs: BTreeMap::new(),
            keys: BTreeMap::new(),
            caps: BTreeMap::new(),
            next_cap: 0,
        };
        if records.is_empty() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|span| span.as_nanos())
                .unwrap_or(0);
            broker.domain = format!("hd-{nanos:x}-{}", std::process::id());
            broker.record(JOURNAL_MAGIC)?;
            broker.record(&format!("domain {}", wal::hex_str(&broker.domain)))?;
        } else {
            broker.replay(&records)?;
        }
        broker.epoch += 1;
        broker.record(&format!("open {}", broker.epoch))?;
        Ok(Self {
            broker,
            _lock: lock,
        })
    }

    /// Admit one run for `key` under `proposer`. Repeating identical
    /// immutable input returns the original run; different input under the
    /// same key is [`Error::Conflict`].
    pub fn admit(&mut self, key: &str, proposer: &str, expected: i64, body: &str) -> Result<RunId> {
        if key.is_empty() || proposer.is_empty() || expected < 0 {
            return Err(Error::Invalid);
        }
        if let Some(run) = self.broker.keys.get(key) {
            let row = &self.broker.runs[run];
            if row.expected == expected && row.body == body && row.proposer == proposer {
                return Ok(RunId {
                    domain: self.broker.domain.clone(),
                    run: *run,
                });
            }
            return Err(Error::Conflict);
        }
        let run = self
            .broker
            .runs
            .keys()
            .max()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::Store)?;
        self.broker.record(&format!(
            "admit {} {} {} {} {}",
            run,
            wal::hex_str(key),
            wal::hex_str(proposer),
            expected,
            wal::hex_str(body),
        ))?;
        self.broker.runs.insert(
            run,
            RunRow {
                key: key.to_owned(),
                proposer: proposer.to_owned(),
                expected,
                body: body.to_owned(),
                state: RunState::Active,
                cancel_requested: false,
                revoked: false,
                grant_generation: 0,
                review: None,
                effect: None,
            },
        );
        self.broker.keys.insert(key.to_owned(), run);
        Ok(RunId {
            domain: self.broker.domain.clone(),
            run,
        })
    }

    /// Bind a fresh participant capability to an existing run at the
    /// current epoch. The identity and rights come from the trusted
    /// caller, never from wire input.
    pub fn bind(&mut self, run: &RunId, identity: &str, rights: Rights) -> Result<Handle> {
        if identity.is_empty() {
            return Err(Error::Invalid);
        }
        self.broker.run_row(run)?;
        self.broker.next_cap += 1;
        self.broker.caps.insert(
            self.broker.next_cap,
            CapRow {
                run: run.run,
                identity: identity.to_owned(),
                rights,
                parent: None,
                dead: false,
            },
        );
        Ok(Handle {
            id: self.broker.next_cap,
            epoch: self.broker.epoch,
        })
    }

    /// The immutable proposal text admitted for the handle's run.
    pub fn proposal(&self, who: &Handle) -> Result<String> {
        let cap = self.check_handle(who)?;
        let run = cap.run;
        Ok(self.broker.runs[&run].body.clone())
    }

    /// Record the review on the immutable proposal. The two-person rule:
    /// the reviewer must be an identity other than the proposer, and the
    /// handle must hold [`REVIEW`]. The review is immutable once recorded
    /// — an identical retry is inert, a different text is
    /// [`Error::Conflict`] — and the window closes at a dispatch marker.
    pub fn comment(&mut self, who: &Handle, text: &str) -> Result<()> {
        let cap = self.check_handle(who)?;
        if !cap.rights.covers(REVIEW) {
            return Err(Error::Denied);
        }
        if text.trim().is_empty() {
            return Err(Error::Invalid);
        }
        let reviewer = cap.identity.clone();
        let row = self.broker.runs.get(&cap.run).ok_or(Error::NotFound)?;
        if reviewer == row.proposer {
            return Err(Error::Denied);
        }
        if row.state != RunState::Active || row.effect.is_some() {
            return Err(Error::Denied);
        }
        match &row.review {
            Some(existing) if existing.reviewer == reviewer && existing.text == text => Ok(()),
            Some(_) => Err(Error::Conflict),
            None => {
                let run = cap.run;
                self.broker.record(&format!(
                    "review {} {} {}",
                    run,
                    wal::hex_str(&reviewer),
                    wal::hex_str(text),
                ))?;
                self.broker
                    .runs
                    .get_mut(&run)
                    .ok_or(Error::NotFound)?
                    .review = Some(Review {
                    reviewer,
                    text: text.to_owned(),
                });
                Ok(())
            }
        }
    }

    /// Mint a dispatch candidate for a [`PUBLISH`] holder on an admissible
    /// run: active, reviewed by another identity, not revoked and not
    /// asked to cancel.
    pub fn prepare(&mut self, who: &Handle) -> Result<Permit> {
        self.check_handle(who)?;
        let run = RunId {
            domain: self.broker.domain.clone(),
            run: self.broker.caps[&who.id].run,
        };
        let fence = Fence {
            domain_epoch: 1,
            owner_epoch: self.broker.epoch,
            attempt: self.broker.epoch,
        };
        self.broker.issue(who, &run, fence)
    }

    /// Monotonically revoke the run's dispatch authority. Outstanding
    /// permits die with the grant generation; nothing re-grants
    /// automatically.
    pub fn revoke(&mut self, run: &RunId) -> Result<()> {
        self.broker.run_row(run)?;
        self.broker.record(&format!("revoke {}", run.run))?;
        let row = self.broker.runs.get_mut(&run.run).ok_or(Error::NotFound)?;
        row.revoked = true;
        row.grant_generation += 1;
        Ok(())
    }

    /// Kill one capability slot; every handle derived from it dies at the
    /// same serialization point.
    pub fn revoke_capability(&mut self, cap: &Handle) -> Result<()> {
        Authority::revoke(&mut self.broker, cap)
    }

    /// Derive a strictly narrower handle from `parent`.
    pub fn derive(&mut self, parent: &Handle, rights: Rights) -> Result<Handle> {
        Authority::derive(&mut self.broker, parent, rights)
    }

    /// Durably record a cancellation request. This is not confirmation
    /// of stop.
    pub fn request_cancel(&mut self, run: &RunId) -> Result<()> {
        self.broker.run_row(run)?;
        self.broker.record(&format!("cancel {}", run.run))?;
        self.broker
            .runs
            .get_mut(&run.run)
            .ok_or(Error::NotFound)?
            .cancel_requested = true;
        Ok(())
    }

    /// Confirm stop only while cancellation was requested, the run is
    /// still active and no dispatch marker exists. Once an effect may
    /// have left, stop is never inferred.
    pub fn confirm_unstarted_stop(&mut self, run: &RunId) -> Result<()> {
        let row = self.broker.run_row(run)?;
        if row.state == RunState::Stopped {
            return Ok(());
        }
        if !row.cancel_requested || row.effect.is_some() {
            return Err(Error::Denied);
        }
        if row.state != RunState::Active {
            return Err(Error::Conflict);
        }
        self.broker.record(&format!("stop {}", run.run))?;
        self.broker
            .runs
            .get_mut(&run.run)
            .ok_or(Error::NotFound)?
            .state = RunState::Stopped;
        Ok(())
    }

    /// Observe a run. Reading never ends a run, bumps the epoch or
    /// dispatches.
    pub fn snapshot(&self, run: &RunId) -> Result<Snapshot> {
        let row = self.broker.run_row(run)?;
        Ok(Snapshot {
            run: run.clone(),
            state: row.state.clone(),
            cancel_requested: row.cancel_requested,
            effect: Broker::effect_of(row, &run.domain, run.run),
            review: row.review.clone(),
        })
    }

    /// Admit the effect through the core broker: reserve durably, execute
    /// once, settle by full effect identity. Repeats return the recorded
    /// effect.
    pub fn publish<E: Executor<Write, Outcome>>(
        &mut self,
        permit: &Permit,
        exec: &mut E,
    ) -> Result<Effect<Outcome>> {
        orditela_core::submit(&mut self.broker, exec, permit)
    }

    /// Reconcile an uncertain effect by its original identity. Never
    /// executes.
    pub fn recover<E: Executor<Write, Outcome>>(
        &mut self,
        run: &RunId,
        exec: &mut E,
    ) -> Result<Effect<Outcome>> {
        orditela_core::reconcile(&mut self.broker, exec, run)
    }

    /// Minted handles carry the epoch they were bound under; the run's
    /// existence is proven by the handle's own row.
    fn check_handle(&self, who: &Handle) -> Result<&CapRow> {
        if who.epoch != self.broker.epoch {
            return Err(Error::Stale);
        }
        self.broker.caps.get(&who.id).ok_or(Error::Denied)
    }
}
