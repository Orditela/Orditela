//! Independent artifact executor: committed revisions and first-hand receipts
//! live in their own SQLite store, so a host crash between commit and
//! settlement is recoverable by the original effect identity alone.
use std::path::Path;
use std::time::Duration;

use orditela_core::{Cas, EffectId, Executor, Invocation, Receipt, Verdict};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::storage::{ARTIFACT_APP, ensure_writable};
use crate::{Error, Outcome, Result, Write, outcome_from, outcome_kind_value};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS revisions (
    domain TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (domain, revision)
);
CREATE TABLE IF NOT EXISTS receipts (
    domain TEXT NOT NULL,
    run INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    outcome_kind TEXT NOT NULL,
    outcome_value INTEGER NOT NULL,
    PRIMARY KEY (domain, run, attempt, ordinal)
);
";

/// Versioned document store. `execute` compares the expected revision inside
/// one immediate transaction and commits revision plus receipt atomically;
/// `lookup` only reads by the complete original effect identity.
pub struct ArtifactStore {
    conn: Connection,
}

impl ArtifactStore {
    /// Open (creating if needed) the independent store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::ZERO)?;
        conn.execute_batch("PRAGMA synchronous = FULL")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if ensure_writable(&tx, ARTIFACT_APP)? {
            tx.execute_batch(SCHEMA)?;
        }
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Committed artifact versions for `domain`, independent of the journal.
    pub fn write_count(&self, domain: &str) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM revisions WHERE domain = ?1",
            params![domain],
            |row| row.get(0),
        )?)
    }

    /// Exact committed revision bytes, if present. Never repairs or rewrites.
    pub fn read_revision(&self, domain: &str, revision: i64) -> Result<Option<String>> {
        self.read(domain, revision)
    }
}

impl Cas for ArtifactStore {
    type Artifact = str;
    type Bytes = String;
    type Error = Error;

    /// Conditional compare-and-set: `Committed` commits `expected + 1`,
    /// `Conflict` reports the authoritative live revision and writes nothing.
    fn commit(&mut self, domain: &str, expected: i64, body: String) -> Result<Verdict> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let verdict = cas_on(&tx, domain, expected, &body)?;
        tx.commit()?;
        Ok(verdict)
    }

    fn read(&self, domain: &str, revision: i64) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT body FROM revisions WHERE domain = ?1 AND revision = ?2",
                params![domain, revision],
                |row| row.get(0),
            )
            .optional()?)
    }
}

/// The shared compare-and-set inside the caller's transaction: commit the
/// next revision iff `expected` equals the live revision; a stale proposal
/// reports it and changes nothing.
fn cas_on(conn: &Connection, domain: &str, expected: i64, body: &str) -> Result<Verdict> {
    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(revision), 0) FROM revisions WHERE domain = ?1",
        params![domain],
        |row| row.get(0),
    )?;
    if current != expected {
        return Ok(Verdict::Conflict(current));
    }
    let revision = current.checked_add(1).ok_or(Error::Store)?;
    conn.execute(
        "INSERT INTO revisions (domain, revision, body) VALUES (?1, ?2, ?3)",
        params![domain, revision, body],
    )?;
    Ok(Verdict::Committed(revision))
}

impl Executor<Write, Outcome> for ArtifactStore {
    /// Conditional compare-and-set: `Published` commits `expected + 1`,
    /// `Conflict` reports the authoritative current revision and writes no
    /// revision. Either way the receipt is committed in the same transaction.
    /// `None` means the outcome cannot be proven — never a retry instruction.
    fn execute(&mut self, operation: &Invocation<Write>) -> Option<Receipt<Outcome>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        let verdict = cas_on(
            &tx,
            &operation.id.domain,
            operation.payload.expected,
            &operation.payload.body,
        )
        .ok()?;
        let outcome = match verdict {
            Verdict::Committed(revision) => Outcome::Published(revision),
            Verdict::Conflict(revision) => Outcome::Conflict(revision),
        };
        let (kind, value) = outcome_kind_value(&outcome);
        tx.execute(
            "INSERT INTO receipts
             (domain, run, attempt, ordinal, outcome_kind, outcome_value)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                operation.id.domain,
                operation.id.run,
                operation.id.attempt,
                operation.id.ordinal,
                kind,
                value
            ],
        )
        .ok()?;
        tx.commit().ok()?;
        Some(Receipt {
            id: operation.id.clone(),
            outcome,
        })
    }

    /// Read-only receipt lookup by the full original effect identity.
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Outcome>> {
        let (kind, value): (String, i64) = self
            .conn
            .query_row(
                "SELECT outcome_kind, outcome_value FROM receipts
                 WHERE domain = ?1 AND run = ?2 AND attempt = ?3 AND ordinal = ?4",
                params![id.domain, id.run, id.attempt, id.ordinal],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()??;
        Some(Receipt {
            id: id.clone(),
            outcome: outcome_from(&kind, value).ok()?,
        })
    }
}
