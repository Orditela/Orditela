//! Trusted single-owner local reference host. One durable journal per private
//! directory serializes admission, review, dispatch reservation and settlement;
//! a held file lock fences previous owners across reopen. Storage errors are
//! reported without paths or driver detail.
#![forbid(unsafe_code)]

mod artifact;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod integrity;
mod journal;
mod runtime;
mod storage;

use std::fs::{File, OpenOptions};
use std::path::Path;

pub use artifact::ArtifactStore;
pub use orditela_core::{Cas, Effect, EffectId, Executor, Invocation, Receipt, Verdict};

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
    /// Immutable input, receipt or schema contradicts the recorded fact.
    Conflict,
    /// Another live host owns this directory.
    Busy,
    /// The referenced run, admission key, revision or store does not exist.
    NotFound,
    /// Caller input violates the admission contract.
    Invalid,
    /// The store schema version is not supported; nothing was mutated.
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
            Error::NotFound => "referenced run, key or artifact does not exist",
            Error::Invalid => "invalid input",
            Error::Unsupported => "store schema version is not supported",
            Error::Store => "storage operation failed",
        })
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Error::Store
    }
}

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

/// Run lifecycle as recorded by the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunState {
    Active,
    Completed,
    Failed,
    Stopped,
}

/// Conditional document write carried by the single effect of a run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Write {
    pub expected: i64,
    pub body: String,
}

/// Read-only projection of one run; observation has no lifecycle effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub run: RunId,
    pub state: RunState,
    pub cancel_requested: bool,
    pub effect: Effect<Outcome>,
    pub comment: Option<String>,
}

/// Participant role bound by the trusted composition root at `bind` time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Writer,
    Reviewer,
}

/// Opaque participant capability bound to domain, run, open epoch and role.
/// Only [`LocalHost::bind`] issues one; it is not caller-constructible.
pub struct Participant {
    domain: String,
    run: i64,
    epoch: i64,
    role: Role,
}

/// Opaque dispatch candidate bound to run, epoch and grant generation.
/// Only [`LocalHost::prepare`] issues one; it is not caller-constructible.
pub struct Permit {
    run: RunId,
    epoch: i64,
    grant_generation: i64,
}

/// The trusted single-owner host. Holds the journal connection and the OS
/// directory lock for its whole lifetime; dropping it releases the lock and
/// fences every participant and permit it issued.
pub struct LocalHost {
    journal: journal::SqlJournal,
    _lock: File,
}

impl LocalHost {
    /// Open the trusted existing private directory `dir`. The OS lock is taken
    /// before any ownership change; the durable domain is created once and the
    /// owner epoch is incremented on every open. Returns [`Error::Busy`] without
    /// mutation while another host holds the lock.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::acquire(dir, false)
    }

    /// Wait on the same OS writer lock without expiring an in-hand outcome.
    /// Do not call while holding this directory's existing host.
    pub fn open_wait(dir: &Path) -> Result<Self> {
        Self::acquire(dir, true)
    }

    fn acquire(dir: &Path, wait: bool) -> Result<Self> {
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

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(dir.join(journal::LOCK_NAME))
            .map_err(|_| Error::Store)?;
        if wait {
            loop {
                match lock.lock() {
                    Ok(()) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Error::Store),
                }
            }
        } else {
            lock.try_lock().map_err(|error| match error {
                std::fs::TryLockError::WouldBlock => Error::Busy,
                _ => Error::Store,
            })?;
        }

        let (conn, domain, epoch) = journal::open(dir)?;
        Ok(Self {
            journal: journal::SqlJournal::new(conn, domain, epoch),
            _lock: lock,
        })
    }

    /// Admit one run for `key`. Repeating identical immutable input returns the
    /// original run; different input under the same key is [`Error::Conflict`].
    pub fn admit(&mut self, key: &str, expected: i64, body: &str) -> Result<RunId> {
        if key.is_empty() || expected < 0 {
            return Err(Error::Invalid);
        }
        self.journal.admit(key, expected, body)
    }

    /// Bind a fresh participant to an existing run at the current open epoch.
    /// The role comes from the trusted caller, never from wire input.
    pub fn bind(&self, run: &RunId, role: Role) -> Result<Participant> {
        self.journal.require_run(&run.domain, run.run)?;
        Ok(Participant {
            domain: self.journal.domain.clone(),
            run: run.run,
            epoch: self.journal.epoch,
            role,
        })
    }

    /// The immutable proposal text admitted for the participant's run.
    pub fn proposal(&self, who: &Participant) -> Result<String> {
        self.check_participant(who)?;
        self.journal.proposal_body(&who.domain, who.run)
    }

    /// Record the reviewer's durable comment on the immutable proposal. Only a
    /// reviewer bound to this run and epoch may comment, and only while the run
    /// is active with no dispatch marker; the review is immutable once recorded
    /// — an identical retry is inert, a different text is [`Error::Conflict`].
    pub fn comment(&mut self, who: &Participant, text: &str) -> Result<()> {
        self.check_participant(who)?;
        if who.role != Role::Reviewer {
            return Err(Error::Denied);
        }
        if text.trim().is_empty() {
            return Err(Error::Invalid);
        }
        self.journal.set_comment(&who.domain, who.run, text)
    }

    /// Issue a dispatch candidate for a writer. Requires an active run that is
    /// not revoked, has a recorded review comment, and has no cancellation
    /// request.
    pub fn prepare(&self, who: &Participant) -> Result<Permit> {
        self.check_participant(who)?;
        if who.role != Role::Writer {
            return Err(Error::Denied);
        }
        let candidate = self
            .journal
            .candidate(&who.domain, who.run)?
            .ok_or(Error::NotFound)?;
        if !candidate.admissible {
            return Err(Error::Denied);
        }
        Ok(Permit {
            run: RunId {
                domain: who.domain.clone(),
                run: who.run,
            },
            epoch: self.journal.epoch,
            grant_generation: candidate.grant_generation,
        })
    }

    /// Monotonically revoke the run's dispatch authority. Outstanding permits
    /// die with the grant generation; nothing re-grants automatically.
    pub fn revoke(&mut self, run: &RunId) -> Result<()> {
        self.journal.revoke(run)
    }

    /// Durably record a cancellation request. This is not confirmation of stop.
    pub fn request_cancel(&mut self, run: &RunId) -> Result<()> {
        self.journal.request_cancel(run)
    }

    /// Confirm stop only while cancellation was requested and no dispatch
    /// marker exists. Once an effect may have left, stop is never inferred.
    pub fn confirm_unstarted_stop(&mut self, run: &RunId) -> Result<()> {
        self.journal.confirm_stop(run)
    }

    /// Observe a run. Reading never ends a run, bumps the epoch or dispatches.
    pub fn snapshot(&self, run: &RunId) -> Result<Snapshot> {
        self.journal.snapshot(run)
    }

    /// Admit the effect through the core broker: reserve durably, execute once,
    /// settle by full effect identity. Repeats return the recorded effect.
    pub fn publish<E: Executor<Write, Outcome>>(
        &mut self,
        permit: &Permit,
        exec: &mut E,
    ) -> Result<Effect<Outcome>> {
        orditela_core::submit(&mut self.journal, exec, permit)
    }

    /// Reconcile an uncertain effect by its original identity. Never executes.
    pub fn recover<E: Executor<Write, Outcome>>(
        &mut self,
        run: &RunId,
        exec: &mut E,
    ) -> Result<Effect<Outcome>> {
        orditela_core::reconcile(&mut self.journal, exec, run)
    }

    /// Minted handles carry the domain and epoch they were bound under; the
    /// run's existence is proven by the operation's own query.
    fn check_participant(&self, who: &Participant) -> Result<()> {
        if who.domain != self.journal.domain || who.epoch != self.journal.epoch {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// Operator read of one admission key. Opens the journal read-only: no lock,
/// no epoch bump, no mutation — safe while a host is alive.
pub fn inspect(dir: &Path, key: &str) -> Result<Snapshot> {
    journal::inspect(dir, key)
}

pub(crate) fn outcome_kind_value(outcome: &Outcome) -> (&'static str, i64) {
    match outcome {
        Outcome::Published(revision) => ("published", *revision),
        Outcome::Conflict(revision) => ("conflict", *revision),
    }
}

pub(crate) fn outcome_from(kind: &str, value: i64) -> Result<Outcome> {
    match kind {
        "published" if value > 0 => Ok(Outcome::Published(value)),
        "conflict" if value >= 0 => Ok(Outcome::Conflict(value)),
        _ => Err(Error::Store),
    }
}
