//! Durable journal: one authority domain per directory, sequential runs,
//! one may-dispatch marker and at most one settled receipt per run.
use std::path::Path;
use std::time::Duration;

use orditela_core::{
    Cancellation, Effect, EffectId, Invocation, Ledger, Lifecycle, Receipt, Reservation, Status,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::storage::{JOURNAL_APP, ensure_header, ensure_writable};
use crate::{
    Error, Outcome, Permit, Result, RunId, RunState, Snapshot, Write, outcome_from,
    outcome_kind_value,
};

pub(crate) const JOURNAL_NAME: &str = "journal.sqlite3";
pub(crate) const LOCK_NAME: &str = "host.lock";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS owner (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    domain TEXT NOT NULL,
    epoch INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admissions (
    domain TEXT NOT NULL,
    key TEXT NOT NULL,
    run INTEGER NOT NULL,
    PRIMARY KEY (domain, key)
);
CREATE TABLE IF NOT EXISTS runs (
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
CREATE TABLE IF NOT EXISTS effects (
    domain TEXT NOT NULL,
    run INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    outcome_kind TEXT,
    outcome_value INTEGER,
    PRIMARY KEY (domain, run)
);
";

/// Open or initialize the journal and claim the next owner epoch. The caller
/// must already hold the directory lock; a foreign or newer schema is an error
/// before any mutation.
pub(crate) fn open(dir: &Path) -> Result<(Connection, String, i64)> {
    let mut conn = Connection::open(dir.join(JOURNAL_NAME))?;
    conn.busy_timeout(Duration::ZERO)?;
    conn.execute_batch("PRAGMA synchronous = FULL")?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if ensure_writable(&tx, JOURNAL_APP)? {
        tx.execute_batch(SCHEMA)?;
        // The domain is a locator, not authority; SQL supplies the randomness.
        tx.execute(
            "INSERT INTO owner (id, domain, epoch)
             VALUES (1, 'dom-' || lower(hex(randomblob(16))), 0)",
            [],
        )?;
    }
    // The SDK namespace is additive, including on existing document journals.
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_cells (
             key TEXT PRIMARY KEY NOT NULL,
             revision BLOB NOT NULL CHECK(length(revision) = 8 AND revision != zeroblob(8)),
             value BLOB NOT NULL
         ) WITHOUT ROWID;",
    )?;
    let (domain, epoch): (String, i64) = tx.query_row(
        "UPDATE owner SET epoch = epoch + 1 WHERE id = 1 RETURNING domain, epoch",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    tx.commit()?;
    Ok((conn, domain, epoch))
}

/// Operator read of one admission key on a separate read transaction. Never
/// creates the file, takes the host lock, advances the epoch or reads the
/// proposal body; safe while a host is alive.
pub(crate) fn inspect(dir: &Path, key: &str) -> Result<Snapshot> {
    let path = dir.join(JOURNAL_NAME);
    if !path.try_exists().map_err(|_| Error::Store)? {
        return Err(Error::NotFound);
    }
    let mut conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(Duration::ZERO)?;
    let tx = conn.transaction()?;
    ensure_header(&tx, JOURNAL_APP)?;
    let (domain, run): (String, i64) = tx
        .query_row(
            "SELECT a.domain, a.run
             FROM owner o
             JOIN admissions a ON a.domain = o.domain AND a.key = ?1
             WHERE o.id = 1",
            params![key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let snapshot = snapshot_on(&tx, &domain, run)?;
    tx.commit()?;
    Ok(snapshot)
}

fn parse_state(text: &str) -> Result<RunState> {
    match text {
        "active" => Ok(RunState::Active),
        "completed" => Ok(RunState::Completed),
        "failed" => Ok(RunState::Failed),
        "stopped" => Ok(RunState::Stopped),
        _ => Err(Error::Store),
    }
}

struct EffectRow {
    attempt: i64,
    ordinal: i64,
    outcome_kind: Option<String>,
    outcome_value: Option<i64>,
}

fn load_effect(conn: &Connection, domain: &str, run: i64) -> Result<Option<EffectRow>> {
    conn.query_row(
        "SELECT attempt, ordinal, outcome_kind, outcome_value
         FROM effects WHERE domain = ?1 AND run = ?2",
        params![domain, run],
        |row| {
            Ok(EffectRow {
                attempt: row.get(0)?,
                ordinal: row.get(1)?,
                outcome_kind: row.get(2)?,
                outcome_value: row.get(3)?,
            })
        },
    )
    .optional()
    .map_err(Error::from)
}

fn effect_from_row(domain: &str, run: i64, row: &EffectRow) -> Result<Effect<Outcome>> {
    let id = EffectId {
        domain: domain.to_owned(),
        run,
        attempt: row.attempt,
        ordinal: row.ordinal,
    };
    match (&row.outcome_kind, row.outcome_value) {
        (None, None) => Ok(Effect::InDoubt(id)),
        (Some(kind), Some(value)) => Ok(Effect::Settled(Receipt {
            id,
            outcome: outcome_from(kind, value)?,
        })),
        _ => Err(Error::Store),
    }
}

/// One consistent LEFT JOIN projection: run flags plus the effect marker,
/// never the proposal body.
fn snapshot_on(conn: &Connection, domain: &str, run: i64) -> Result<Snapshot> {
    let row = conn
        .query_row(
            "SELECT r.state, r.cancel_requested, r.comment,
                    e.attempt, e.ordinal, e.outcome_kind, e.outcome_value
             FROM runs r
             LEFT JOIN effects e ON e.domain = r.domain AND e.run = r.run
             WHERE r.domain = ?1 AND r.run = ?2",
            params![domain, run],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let (state, cancel_requested, comment, attempt, ordinal, outcome_kind, outcome_value) = row;
    let effect = match attempt {
        None => Effect::Unsent,
        Some(attempt) => effect_from_row(
            domain,
            run,
            &EffectRow {
                attempt,
                ordinal: ordinal.ok_or(Error::Store)?,
                outcome_kind,
                outcome_value,
            },
        )?,
    };
    Ok(Snapshot {
        run: RunId {
            domain: domain.to_owned(),
            run,
        },
        state: parse_state(&state)?,
        cancel_requested: cancel_requested != 0,
        effect,
        comment,
    })
}

/// Dispatch-candidate projection: small flags only, never the proposal body.
pub(crate) struct Candidate {
    pub(crate) expected: i64,
    pub(crate) grant_generation: i64,
    pub(crate) admissible: bool,
}

fn load_candidate(conn: &Connection, domain: &str, run: i64) -> Result<Option<Candidate>> {
    conn.query_row(
        "SELECT expected, grant_generation,
                state = 'active' AND NOT revoked
                AND comment IS NOT NULL AND NOT cancel_requested
         FROM runs WHERE domain = ?1 AND run = ?2",
        params![domain, run],
        |row| {
            Ok(Candidate {
                expected: row.get(0)?,
                grant_generation: row.get(1)?,
                admissible: row.get::<_, bool>(2)?,
            })
        },
    )
    .optional()
    .map_err(Error::from)
}

/// The journal behind [`crate::LocalHost`]. Implements the core `Ledger`
/// port privately; it is never exposed for arbitrary receipt injection.
pub(crate) struct SqlJournal {
    pub(crate) conn: Connection,
    pub(crate) domain: String,
    pub(crate) epoch: i64,
}

impl SqlJournal {
    pub(crate) fn new(conn: Connection, domain: String, epoch: i64) -> Self {
        Self {
            conn,
            domain,
            epoch,
        }
    }

    pub(crate) fn admit(&mut self, key: &str, expected: i64, body: &str) -> Result<RunId> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT r.run, r.expected, r.body
                 FROM admissions a
                 JOIN runs r ON r.domain = a.domain AND r.run = a.run
                 WHERE a.domain = ?1 AND a.key = ?2",
                params![self.domain, key],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((run, admitted_expected, admitted_body)) = existing {
            if admitted_expected == expected && admitted_body == body {
                return Ok(RunId {
                    domain: self.domain.clone(),
                    run,
                });
            }
            return Err(Error::Conflict);
        }
        let run: i64 = tx.query_row(
            "SELECT COALESCE(MAX(run), 0) + 1 FROM runs WHERE domain = ?1",
            params![self.domain],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO runs
             (domain, run, expected, body, state, cancel_requested, revoked, grant_generation, comment)
             VALUES (?1, ?2, ?3, ?4, 'active', 0, 0, 0, NULL)",
            params![self.domain, run, expected, body],
        )?;
        tx.execute(
            "INSERT INTO admissions (domain, key, run) VALUES (?1, ?2, ?3)",
            params![self.domain, key, run],
        )?;
        tx.commit()?;
        Ok(RunId {
            domain: self.domain.clone(),
            run,
        })
    }

    pub(crate) fn require_run(&self, domain: &str, run: i64) -> Result<()> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM runs WHERE domain = ?1 AND run = ?2",
                params![domain, run],
                |row| row.get(0),
            )
            .optional()?;
        found.map(|_| ()).ok_or(Error::NotFound)
    }

    pub(crate) fn candidate(&self, domain: &str, run: i64) -> Result<Option<Candidate>> {
        load_candidate(&self.conn, domain, run)
    }

    pub(crate) fn proposal_body(&self, domain: &str, run: i64) -> Result<String> {
        self.conn
            .query_row(
                "SELECT body FROM runs WHERE domain = ?1 AND run = ?2",
                params![domain, run],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::NotFound)
    }

    /// Record the review on the immutable proposal. Refuses once the run
    /// settled or a dispatch marker exists; an identical recorded review is
    /// inert, a different one conflicts.
    pub(crate) fn set_comment(&mut self, domain: &str, run: i64, text: &str) -> Result<()> {
        let row = self
            .conn
            .query_row(
                "SELECT r.state, r.comment,
                        EXISTS(SELECT 1 FROM effects e
                               WHERE e.domain = r.domain AND e.run = r.run)
                 FROM runs r WHERE r.domain = ?1 AND r.run = ?2",
                params![domain, run],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let (state, comment, dispatched) = row;
        if parse_state(&state)? != RunState::Active || dispatched {
            return Err(Error::Denied);
        }
        match comment {
            Some(existing) if existing == text => Ok(()),
            Some(_) => Err(Error::Conflict),
            None => {
                self.conn.execute(
                    "UPDATE runs SET comment = ?3 WHERE domain = ?1 AND run = ?2",
                    params![domain, run, text],
                )?;
                Ok(())
            }
        }
    }

    pub(crate) fn revoke(&mut self, run: &RunId) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE runs SET revoked = 1, grant_generation = grant_generation + 1
             WHERE domain = ?1 AND run = ?2",
            params![run.domain, run.run],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(crate) fn request_cancel(&mut self, run: &RunId) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE runs SET cancel_requested = 1 WHERE domain = ?1 AND run = ?2",
            params![run.domain, run.run],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Confirm stop only while cancellation was requested, the run is still
    /// active and no dispatch marker exists. Never infers stop after dispatch.
    pub(crate) fn confirm_stop(&mut self, run: &RunId) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT r.state, r.cancel_requested,
                        EXISTS(SELECT 1 FROM effects e
                               WHERE e.domain = r.domain AND e.run = r.run)
                 FROM runs r WHERE r.domain = ?1 AND r.run = ?2",
                params![run.domain, run.run],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let (state, cancel_requested, dispatched) = row;
        let state = parse_state(&state)?;
        if state == RunState::Stopped {
            tx.commit()?;
            return Ok(());
        }
        if cancel_requested == 0 {
            return Err(Error::Denied);
        }
        if dispatched {
            return Err(Error::Denied);
        }
        if state != RunState::Active {
            return Err(Error::Conflict);
        }
        tx.execute(
            "UPDATE runs SET state = 'stopped' WHERE domain = ?1 AND run = ?2",
            params![run.domain, run.run],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn snapshot(&self, run: &RunId) -> Result<Snapshot> {
        snapshot_on(&self.conn, &run.domain, run.run)
    }
}

impl Ledger for SqlJournal {
    type Permit = Permit;
    type Run = RunId;
    type Payload = Write;
    type Outcome = Outcome;
    type Error = Error;

    /// Order revocation, ownership and dispatch admission at one boundary. An
    /// existing marker is reported, never dispatched again; a fresh marker is
    /// persisted with its original attempt before `Dispatch` is returned.
    fn reserve(
        &mut self,
        permit: &Permit,
    ) -> std::result::Result<Reservation<Write, Outcome>, Error> {
        if permit.run.domain != self.domain || permit.epoch != self.epoch {
            return Err(Error::Stale);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(effect_row) = load_effect(&tx, &self.domain, permit.run.run)? {
            return Ok(Reservation::Existing(effect_from_row(
                &self.domain,
                permit.run.run,
                &effect_row,
            )?));
        }
        let candidate =
            load_candidate(&tx, &self.domain, permit.run.run)?.ok_or(Error::NotFound)?;
        if !candidate.admissible || candidate.grant_generation != permit.grant_generation {
            return Err(Error::Denied);
        }
        let body: String = tx.query_row(
            "SELECT body FROM runs WHERE domain = ?1 AND run = ?2",
            params![self.domain, permit.run.run],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO effects (domain, run, attempt, ordinal) VALUES (?1, ?2, ?3, 1)",
            params![self.domain, permit.run.run, self.epoch],
        )?;
        tx.commit()?;
        Ok(Reservation::Dispatch(Invocation {
            id: EffectId {
                domain: self.domain.clone(),
                run: permit.run.run,
                attempt: self.epoch,
                ordinal: 1,
            },
            payload: Write {
                expected: candidate.expected,
                body,
            },
        }))
    }

    /// One consistent durable read: lifecycle, cancellation and the effect
    /// record. Reading never mutates; a missing run is `Error::NotFound`.
    fn status(&self, run: &RunId) -> Result<Status<Outcome>> {
        let snap = snapshot_on(&self.conn, &run.domain, run.run)?;
        let lifecycle = match snap.state {
            RunState::Active => Lifecycle::Active,
            RunState::Completed => Lifecycle::Completed,
            RunState::Failed => Lifecycle::Failed,
            RunState::Stopped => Lifecycle::Stopped,
        };
        let cancellation = if snap.cancel_requested {
            Cancellation::Requested
        } else {
            Cancellation::None
        };
        Ok(Status {
            lifecycle,
            cancellation,
            effect: snap.effect,
        })
    }

    /// Settle only on the full original effect identity. The same receipt is
    /// inert; conflicting evidence cannot mutate the record.
    fn settle(&mut self, receipt: &Receipt<Outcome>) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored =
            load_effect(&tx, &receipt.id.domain, receipt.id.run)?.ok_or(Error::NotFound)?;
        let original = EffectId {
            domain: receipt.id.domain.clone(),
            run: receipt.id.run,
            attempt: stored.attempt,
            ordinal: stored.ordinal,
        };
        if receipt.id != original {
            return Err(Error::Conflict);
        }
        if let (Some(kind), Some(value)) = (&stored.outcome_kind, stored.outcome_value) {
            if outcome_from(kind, value)? == receipt.outcome {
                tx.commit()?;
                return Ok(());
            }
            return Err(Error::Conflict);
        }
        let (kind, value) = outcome_kind_value(&receipt.outcome);
        outcome_from(kind, value)?;
        tx.execute(
            "UPDATE effects SET outcome_kind = ?3, outcome_value = ?4
             WHERE domain = ?1 AND run = ?2",
            params![receipt.id.domain, receipt.id.run, kind, value],
        )?;
        let state = match receipt.outcome {
            Outcome::Published(_) => "completed",
            Outcome::Conflict(_) => "failed",
        };
        tx.execute(
            "UPDATE runs SET state = ?3 WHERE domain = ?1 AND run = ?2",
            params![receipt.id.domain, receipt.id.run, state],
        )?;
        tx.commit()?;
        Ok(())
    }
}
