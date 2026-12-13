//! A second embedder composed only of public contracts. Every port below is
//! implemented in memory — no private module, database, driver or fixture is
//! imported — and the scenarios exercise dispatch, revocation, recovery,
//! supervision and conditional artifact commits end to end.
use std::collections::BTreeMap;

use orditela_core::{
    Authority, Cancellation, Cas, Directive, Effect, EffectId, Executor, Fence, Invocation, Ledger,
    Lifecycle, Receipt, Reservation, Rights, Status, Supervision, Supervisor, Verdict, reconcile,
    submit,
};

/// Host-side refusal; the only error this fake reports.
#[derive(Debug)]
struct Denied;

/// Opaque capability handle minted by [`Broker`]; not caller-constructible.
struct Cap {
    id: u64,
}

/// Single-dispatch candidate bound to one cap, run, generation and fence.
struct Permit {
    cap: u64,
    run: i64,
    generation: u64,
    fence: Fence,
}

/// Conditional artifact write carried as the effect payload.
struct Write {
    artifact: String,
    expected: i64,
    body: Vec<u8>,
}

struct CapRow {
    parent: Option<u64>,
    rights: Rights,
    revoked: bool,
}

struct EffectRow {
    id: EffectId,
    outcome: Option<Verdict>,
}

struct RunRow {
    lifecycle: Lifecycle,
    cancellation: Cancellation,
    effect: Option<EffectRow>,
    payload: Write,
}

/// In-memory broker: the capability table and WAL ledger sit behind one
/// boundary, so revocation and dispatch admission serialize on the same state.
#[derive(Default)]
struct Broker {
    next_cap: u64,
    live_generation: u64,
    caps: BTreeMap<u64, CapRow>,
    runs: BTreeMap<i64, RunRow>,
    attempts: i64,
}

impl Broker {
    /// Mint the root handle holding every delegable right.
    fn root(&mut self) -> Cap {
        self.next_cap += 1;
        self.caps.insert(
            self.next_cap,
            CapRow {
                parent: None,
                rights: Rights::ALL,
                revoked: false,
            },
        );
        Cap { id: self.next_cap }
    }

    /// Admit one active run carrying its dispatch payload.
    fn admit(&mut self, run: i64, payload: Write) {
        self.runs.insert(
            run,
            RunRow {
                lifecycle: Lifecycle::Active,
                cancellation: Cancellation::None,
                effect: None,
                payload,
            },
        );
    }

    /// A handle lives while neither it nor any ancestor slot was revoked.
    fn live(&self, id: u64) -> bool {
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            match self.caps.get(&current) {
                Some(row) if !row.revoked => cursor = row.parent,
                _ => return false,
            }
        }
        true
    }
}

impl Authority for Broker {
    type Cap = Cap;
    type Permit = Permit;
    type Run = i64;
    type Error = Denied;

    /// Attenuation may only remove bits the parent actually holds.
    fn derive(&mut self, parent: &Cap, rights: Rights) -> Result<Cap, Denied> {
        let row = self.caps.get(&parent.id).ok_or(Denied)?;
        if row.revoked || !row.rights.covers(rights) {
            return Err(Denied);
        }
        self.next_cap += 1;
        self.caps.insert(
            self.next_cap,
            CapRow {
                parent: Some(parent.id),
                rights,
                revoked: false,
            },
        );
        Ok(Cap { id: self.next_cap })
    }

    /// One generation bump retires the slot and every derived handle.
    fn revoke(&mut self, cap: &Cap) -> Result<(), Denied> {
        let row = self.caps.get_mut(&cap.id).ok_or(Denied)?;
        row.revoked = true;
        self.live_generation += 1;
        Ok(())
    }

    /// A dispatch candidate exists only for a live handle under the live
    /// generation; revoked or superseded grants are refused, never queued.
    fn issue(&mut self, cap: &Cap, run: &i64, fence: Fence) -> Result<Permit, Denied> {
        if !self.live(cap.id) {
            return Err(Denied);
        }
        Ok(Permit {
            cap: cap.id,
            run: *run,
            generation: self.live_generation,
            fence,
        })
    }
}

impl Ledger for Broker {
    type Permit = Permit;
    type Run = i64;
    type Payload = Write;
    type Outcome = Verdict;
    type Error = Denied;

    /// Revocation, ownership and admission serialize here: a retired
    /// generation or dead handle never reaches an executor.
    fn reserve(&mut self, permit: &Permit) -> Result<Reservation<Write, Verdict>, Denied> {
        if permit.generation != self.live_generation || !self.live(permit.cap) {
            return Err(Denied);
        }
        let row = self.runs.get(&permit.run).ok_or(Denied)?;
        if row.lifecycle != Lifecycle::Active || row.cancellation != Cancellation::None {
            return Err(Denied);
        }
        if let Some(stored) = &row.effect {
            let effect = match stored.outcome {
                Some(outcome) => Effect::Settled(Receipt {
                    id: stored.id.clone(),
                    outcome,
                }),
                None => Effect::InDoubt(stored.id.clone()),
            };
            return Ok(Reservation::Existing(effect));
        }
        self.attempts += 1;
        let id = EffectId {
            domain: "embed".to_owned(),
            run: permit.run,
            attempt: self.attempts,
            ordinal: 1,
        };
        let payload = Write {
            artifact: row.payload.artifact.clone(),
            expected: row.payload.expected,
            body: row.payload.body.clone(),
        };
        self.runs.get_mut(&permit.run).ok_or(Denied)?.effect = Some(EffectRow {
            id: id.clone(),
            outcome: None,
        });
        Ok(Reservation::Dispatch(Invocation { id, payload }))
    }

    /// One consistent durable read; observing it mutates nothing.
    fn status(&self, run: &i64) -> Result<Status<Verdict>, Denied> {
        let row = self.runs.get(run).ok_or(Denied)?;
        let effect = match &row.effect {
            None => Effect::Unsent,
            Some(stored) => match stored.outcome {
                Some(outcome) => Effect::Settled(Receipt {
                    id: stored.id.clone(),
                    outcome,
                }),
                None => Effect::InDoubt(stored.id.clone()),
            },
        };
        Ok(Status {
            lifecycle: row.lifecycle,
            cancellation: row.cancellation,
            effect,
        })
    }

    /// Only the original identity settles; the same receipt is inert and
    /// contradictory evidence cannot mutate the record.
    fn settle(&mut self, receipt: &Receipt<Verdict>) -> Result<(), Denied> {
        let row = self.runs.get_mut(&receipt.id.run).ok_or(Denied)?;
        let stored = row.effect.as_mut().ok_or(Denied)?;
        if stored.id != receipt.id {
            return Err(Denied);
        }
        match stored.outcome {
            Some(outcome) if outcome == receipt.outcome => Ok(()),
            Some(_) => Err(Denied),
            None => {
                stored.outcome = Some(receipt.outcome);
                row.lifecycle = match receipt.outcome {
                    Verdict::Committed(_) => Lifecycle::Completed,
                    Verdict::Conflict(_) => Lifecycle::Failed,
                };
                Ok(())
            }
        }
    }
}

/// Versioned artifact store: CAS commits plus first-hand executor receipts.
#[derive(Default)]
struct Store {
    revisions: BTreeMap<(String, i64), Vec<u8>>,
    receipts: BTreeMap<EffectId, Verdict>,
}

impl Cas for Store {
    type Artifact = str;
    type Bytes = Vec<u8>;
    type Error = Denied;

    /// Commit `expected + 1` iff `expected` is the live revision; a stale
    /// proposal reports it and writes nothing.
    fn commit(&mut self, artifact: &str, expected: i64, body: Vec<u8>) -> Result<Verdict, Denied> {
        let live = self
            .revisions
            .keys()
            .filter(|(name, _)| name == artifact)
            .map(|(_, revision)| *revision)
            .max()
            .unwrap_or(0);
        if live != expected {
            return Ok(Verdict::Conflict(live));
        }
        let revision = live + 1;
        self.revisions.insert((artifact.to_owned(), revision), body);
        Ok(Verdict::Committed(revision))
    }

    fn read(&self, artifact: &str, revision: i64) -> Result<Option<Vec<u8>>, Denied> {
        Ok(self
            .revisions
            .get(&(artifact.to_owned(), revision))
            .cloned())
    }
}

impl Executor<Write, Verdict> for Store {
    /// CAS first, then custody the first-hand receipt; `None` means the
    /// outcome cannot be proven, never a retry instruction.
    fn execute(&mut self, operation: &Invocation<Write>) -> Option<Receipt<Verdict>> {
        let verdict = self
            .commit(
                &operation.payload.artifact,
                operation.payload.expected,
                operation.payload.body.clone(),
            )
            .ok()?;
        self.receipts.insert(operation.id.clone(), verdict);
        Some(Receipt {
            id: operation.id.clone(),
            outcome: verdict,
        })
    }

    /// Read-only receipt lookup by the complete original effect identity.
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Verdict>> {
        self.receipts.get(id).map(|outcome| Receipt {
            id: id.clone(),
            outcome: *outcome,
        })
    }
}

/// A supervising owner deciding containment from the bound policy only.
struct Lead;

impl Supervisor for Lead {
    type Frame = u64;
    type Exit = ();

    fn decide(&self, _frame: &u64, policy: Supervision, _exit: &()) -> Directive {
        match policy {
            Supervision::OneForOne | Supervision::RestForOne => Directive::Restart,
            Supervision::Temporary => Directive::Stop,
        }
    }
}

/// One admitted run with a derived capability and a minted permit.
fn brokered_run() -> (Broker, Store, Cap, Permit) {
    let mut broker = Broker::default();
    broker.admit(
        1,
        Write {
            artifact: "doc".to_owned(),
            expected: 0,
            body: b"v1".to_vec(),
        },
    );
    let root = broker.root();
    let cap = broker.derive(&root, Rights(0b0011)).unwrap();
    let fence = Fence {
        domain_epoch: 1,
        owner_epoch: 1,
        attempt: 1,
    };
    let permit = broker.issue(&cap, &1, fence).unwrap();
    (broker, Store::default(), cap, permit)
}

#[test]
fn dispatch_once_then_recover_by_original_identity() {
    let (mut broker, mut store, _cap, permit) = brokered_run();

    // Lost reply: the CAS committed but no receipt reached the ledger.
    struct LostReply<'a>(&'a mut Store);
    impl Executor<Write, Verdict> for LostReply<'_> {
        fn execute(&mut self, op: &Invocation<Write>) -> Option<Receipt<Verdict>> {
            let _ = self.0.execute(op);
            None
        }
        fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Verdict>> {
            None
        }
    }

    let uncertain = submit(&mut broker, &mut LostReply(&mut store), &permit).unwrap();
    let Effect::InDoubt(ref original) = uncertain else {
        panic!("one unacknowledged commit must stay in doubt")
    };

    // A repeat submit returns the same marker; nothing executes twice.
    assert_eq!(submit(&mut broker, &mut store, &permit).unwrap(), uncertain);
    assert_eq!(store.revisions.len(), 1);

    // Reconcile by the original identity settles the committed revision.
    let settled = reconcile(&mut broker, &mut store, &1).unwrap();
    assert!(
        matches!(&settled, Effect::Settled(r) if r.id == *original && r.outcome == Verdict::Committed(1))
    );

    let status = broker.status(&1).unwrap();
    assert_eq!(status.lifecycle, Lifecycle::Completed);
    assert_eq!(status.cancellation, Cancellation::None);
    assert_eq!(status.effect, settled);
}

#[test]
fn attenuation_revocation_and_generation_gate_dispatch() {
    let (mut broker, mut store, cap, permit) = brokered_run();

    // Attenuation never widens: a mask outside the parent's rights is refused.
    assert!(broker.derive(&cap, Rights(0b0100)).is_err());

    // The fence ordering is total; stale owners sort below the live fence.
    let stale = Fence {
        domain_epoch: 1,
        owner_epoch: 0,
        attempt: 9,
    };
    assert!(stale < permit.fence);

    // Revoking the capability retires its generation; a permit minted under
    // it can no longer reach the executor.
    broker.revoke(&cap).unwrap();
    assert!(submit(&mut broker, &mut store, &permit).is_err());
    assert!(store.revisions.is_empty());
    assert!(
        broker
            .issue(
                &cap,
                &1,
                Fence {
                    domain_epoch: 1,
                    owner_epoch: 1,
                    attempt: 2,
                },
            )
            .is_err()
    );

    // Revoking an ancestor kills every handle derived from it.
    let mut broker = Broker::default();
    let root = broker.root();
    let child = broker.derive(&root, Rights(0b0001)).unwrap();
    broker.revoke(&root).unwrap();
    assert!(
        broker
            .issue(
                &child,
                &1,
                Fence {
                    domain_epoch: 1,
                    owner_epoch: 1,
                    attempt: 1,
                },
            )
            .is_err()
    );
}

#[test]
fn cas_conflict_preserves_revision_and_supervision_stays_policy_bound() {
    let mut store = Store::default();
    assert_eq!(
        store.commit("doc", 0, b"v1".to_vec()).unwrap(),
        Verdict::Committed(1)
    );
    assert_eq!(
        store.commit("doc", 0, b"v2".to_vec()).unwrap(),
        Verdict::Conflict(1)
    );
    assert_eq!(store.read("doc", 1).unwrap().as_deref(), Some(&b"v1"[..]));
    assert_eq!(
        store.commit("doc", 1, b"v2".to_vec()).unwrap(),
        Verdict::Committed(2)
    );

    // Supervision decides containment under the bound policy and nothing else.
    let lead = Lead;
    assert_eq!(
        lead.decide(&7, Supervision::OneForOne, &()),
        Directive::Restart
    );
    assert_eq!(
        lead.decide(&7, Supervision::RestForOne, &()),
        Directive::Restart
    );
    assert_eq!(
        lead.decide(&7, Supervision::Temporary, &()),
        Directive::Stop
    );
}
