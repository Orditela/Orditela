//! Independent artifact executor: committed revisions and first-hand
//! receipts share one append-only record, so a host crash between the
//! commit and journal settlement is recoverable by the original effect
//! identity alone. A conflict verdict records its receipt without any
//! revision bytes.
use std::collections::BTreeMap;
use std::path::Path;

use orditela_core::{Cas, EffectId, Executor, Invocation, Receipt, Verdict};

use crate::wal::{Log, hex_str, open, unhex};
use crate::{Error, Outcome, Result, Write};

const STORE_MAGIC: &str = "headless-artifacts 1";

/// Versioned artifact store over the append-only record log. `execute`
/// compares the expected revision and commits revision plus receipt in
/// one durable record; `lookup` only reads by the complete original
/// effect identity.
pub struct HeadlessStore {
    log: Log,
    revisions: BTreeMap<(String, i64), String>,
    receipts: BTreeMap<(String, i64, i64, i64), Outcome>,
}

impl HeadlessStore {
    /// Open (creating if needed) the independent store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let (log, records) = open(path)?;
        if records.is_empty() {
            let mut store = Self {
                log,
                revisions: BTreeMap::new(),
                receipts: BTreeMap::new(),
            };
            store.log.append(STORE_MAGIC)?;
            return Ok(store);
        }
        let mut store = Self {
            log,
            revisions: BTreeMap::new(),
            receipts: BTreeMap::new(),
        };
        store.replay(&records)?;
        Ok(store)
    }

    /// Committed revision count for `artifact`: the external-write oracle.
    pub fn write_count(&self, artifact: &str) -> usize {
        self.revisions
            .keys()
            .filter(|(name, _)| name == artifact)
            .count()
    }

    /// Exact committed revision bytes, if present. Never repairs.
    pub fn read_revision(&self, artifact: &str, revision: i64) -> Result<Option<String>> {
        Ok(self
            .revisions
            .get(&(artifact.to_owned(), revision))
            .cloned())
    }

    /// The live (highest committed) revision of `artifact`; 0 when empty.
    fn live_revision(&self, artifact: &str) -> i64 {
        self.revisions
            .keys()
            .filter(|(name, _)| name == artifact)
            .map(|(_, revision)| *revision)
            .max()
            .unwrap_or(0)
    }

    /// One durable record carrying both the verdict's revision bytes (if
    /// committed) and the first-hand receipt under the original identity.
    fn record_effect(
        &mut self,
        id: &EffectId,
        artifact: &str,
        verdict: Verdict,
        body: &str,
    ) -> Result<Outcome> {
        let outcome = match verdict {
            Verdict::Committed(revision) => {
                self.log.append(&format!(
                    "commit {} {} {} {} {} {} {}",
                    hex_str(artifact),
                    revision,
                    hex_str(&id.domain),
                    id.run,
                    id.attempt,
                    id.ordinal,
                    hex_str(body),
                ))?;
                self.revisions
                    .insert((artifact.to_owned(), revision), body.to_owned());
                Outcome::Published(revision)
            }
            Verdict::Conflict(live) => {
                self.log.append(&format!(
                    "conflict {} {} {} {} {} {}",
                    hex_str(artifact),
                    live,
                    hex_str(&id.domain),
                    id.run,
                    id.attempt,
                    id.ordinal,
                ))?;
                Outcome::Conflict(live)
            }
        };
        self.receipts.insert(
            (id.domain.clone(), id.run, id.attempt, id.ordinal),
            outcome.clone(),
        );
        Ok(outcome)
    }

    fn replay(&mut self, records: &[String]) -> Result<()> {
        match records.first().map(String::as_str) {
            Some(STORE_MAGIC) => {}
            _ => return Err(Error::Unsupported),
        }
        for line in &records[1..] {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts.as_slice() {
                ["write", artifact, revision, body] => {
                    let artifact = unhex(artifact).ok_or(Error::Store)?;
                    let revision = revision.parse::<i64>().map_err(|_| Error::Store)?;
                    let body = unhex(body).ok_or(Error::Store)?;
                    self.revisions.insert((artifact, revision), body);
                }
                [
                    "commit",
                    artifact,
                    revision,
                    domain,
                    run,
                    attempt,
                    ordinal,
                    body,
                ] => {
                    let artifact = unhex(artifact).ok_or(Error::Store)?;
                    let revision = revision.parse::<i64>().map_err(|_| Error::Store)?;
                    let domain = unhex(domain).ok_or(Error::Store)?;
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let attempt = attempt.parse::<i64>().map_err(|_| Error::Store)?;
                    let ordinal = ordinal.parse::<i64>().map_err(|_| Error::Store)?;
                    let body = unhex(body).ok_or(Error::Store)?;
                    self.revisions.insert((artifact, revision), body);
                    self.receipts.insert(
                        (domain, run, attempt, ordinal),
                        Outcome::Published(revision),
                    );
                }
                ["conflict", _artifact, live, domain, run, attempt, ordinal] => {
                    let live = live.parse::<i64>().map_err(|_| Error::Store)?;
                    let domain = unhex(domain).ok_or(Error::Store)?;
                    let run = run.parse::<i64>().map_err(|_| Error::Store)?;
                    let attempt = attempt.parse::<i64>().map_err(|_| Error::Store)?;
                    let ordinal = ordinal.parse::<i64>().map_err(|_| Error::Store)?;
                    self.receipts
                        .insert((domain, run, attempt, ordinal), Outcome::Conflict(live));
                }
                _ => return Err(Error::Store),
            }
        }
        Ok(())
    }
}

impl Cas for HeadlessStore {
    type Artifact = str;
    type Bytes = String;
    type Error = Error;

    /// Conditional compare-and-set: `Committed` commits `expected + 1`,
    /// `Conflict` reports the authoritative live revision and writes
    /// nothing.
    fn commit(&mut self, artifact: &str, expected: i64, body: String) -> Result<Verdict> {
        let live = self.live_revision(artifact);
        if live != expected {
            return Ok(Verdict::Conflict(live));
        }
        let revision = live.checked_add(1).ok_or(Error::Store)?;
        self.log.append(&format!(
            "write {} {} {}",
            hex_str(artifact),
            revision,
            hex_str(&body),
        ))?;
        self.revisions.insert((artifact.to_owned(), revision), body);
        Ok(Verdict::Committed(revision))
    }

    fn read(&self, artifact: &str, revision: i64) -> Result<Option<String>> {
        self.read_revision(artifact, revision)
    }
}

impl Executor<Write, Outcome> for HeadlessStore {
    /// Conditional compare-and-set whose verdict and first-hand receipt
    /// are one durable record. `None` means the outcome cannot be proven —
    /// never a retry instruction.
    fn execute(&mut self, operation: &Invocation<Write>) -> Option<Receipt<Outcome>> {
        let live = self.live_revision(&operation.payload.artifact);
        let verdict = if live == operation.payload.expected {
            Verdict::Committed(live.checked_add(1)?)
        } else {
            Verdict::Conflict(live)
        };
        let outcome = self
            .record_effect(
                &operation.id,
                &operation.payload.artifact,
                verdict,
                &operation.payload.body,
            )
            .ok()?;
        Some(Receipt {
            id: operation.id.clone(),
            outcome,
        })
    }

    /// Read-only receipt lookup by the complete original effect identity.
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Outcome>> {
        self.receipts
            .get(&(id.domain.clone(), id.run, id.attempt, id.ordinal))
            .map(|outcome| Receipt {
                id: id.clone(),
                outcome: outcome.clone(),
            })
    }
}
