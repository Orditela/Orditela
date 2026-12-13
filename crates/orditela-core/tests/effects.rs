//! Execution tree, algebraic effect handler stack and the durable
//! Yield/Resume state machine exercised end to end in memory: suspension
//! releases the worker slot, restart reads the committed checkpoint, and
//! resume re-validates the grant generation under the original `EffectId`.
use std::collections::BTreeMap;

use orditela_core::{
    Authority, Cancellation, CeilingHandler, ContinuationToken, DeterministicReplayHandler,
    Directive, Disposition, Effect, EffectHandler, EffectId, EffectKind, Executor, Fence,
    FrameTree, Invocation, Ledger, Lifecycle, Perform, Receipt, Reservation, Resumption, Rights,
    Status, Supervision, Supervisor, Suspension, TerminalDispatch, TreeError, WakeCondition,
    YieldCheckpoint, YieldReason, perform, resume,
};

/// Host-side refusal; the only error this fake reports.
#[derive(Debug)]
struct Denied;

/// Conditional write carried as the effect payload.
struct Write {
    expected: i64,
    body: String,
}

/// Opaque capability handle; not caller-constructible.
struct Cap {
    id: u64,
}

/// Dispatch candidate bound to one cap, run, generation and fence.
#[derive(Debug)]
struct Permit {
    cap: u64,
    run: i64,
    generation: u64,
    fence: Fence,
}

struct CapRow {
    parent: Option<u64>,
    rights: Rights,
    dead: bool,
}

/// Capability broker: generational revocation kills a slot and every
/// handle derived from it at one serialization point.
#[derive(Default)]
struct Caps {
    next: u64,
    generation: u64,
    rows: BTreeMap<u64, CapRow>,
}

impl Caps {
    fn root(&mut self) -> Cap {
        self.next += 1;
        self.rows.insert(
            self.next,
            CapRow {
                parent: None,
                rights: Rights::ALL,
                dead: false,
            },
        );
        Cap { id: self.next }
    }

    fn live(&self, id: u64) -> bool {
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            match self.rows.get(&current) {
                Some(row) if !row.dead => cursor = row.parent,
                _ => return false,
            }
        }
        true
    }
}

impl Authority for Caps {
    type Cap = Cap;
    type Permit = Permit;
    type Run = i64;
    type Error = Denied;

    fn derive(&mut self, parent: &Cap, rights: Rights) -> Result<Cap, Denied> {
        let row = self.rows.get(&parent.id).ok_or(Denied)?;
        if row.dead || !row.rights.covers(rights) {
            return Err(Denied);
        }
        self.next += 1;
        self.rows.insert(
            self.next,
            CapRow {
                parent: Some(parent.id),
                rights,
                dead: false,
            },
        );
        Ok(Cap { id: self.next })
    }

    fn revoke(&mut self, cap: &Cap) -> Result<(), Denied> {
        let row = self.rows.get_mut(&cap.id).ok_or(Denied)?;
        row.dead = true;
        self.generation += 1;
        Ok(())
    }

    /// The resume boundary's generation revalidation: a dead handle is
    /// refused, never queued.
    fn issue(&mut self, cap: &Cap, run: &i64, fence: Fence) -> Result<Permit, Denied> {
        if !self.live(cap.id) {
            return Err(Denied);
        }
        Ok(Permit {
            cap: cap.id,
            run: *run,
            generation: self.generation,
            fence,
        })
    }
}

struct RunRow {
    lifecycle: Lifecycle,
    effect: Option<(EffectId, Option<Vec<u8>>)>,
    payload: Write,
}

/// Durable ledger: one may-dispatch marker and at most one receipt per run.
#[derive(Default)]
struct Wal {
    runs: BTreeMap<i64, RunRow>,
}

impl Wal {
    fn admit(&mut self, run: i64, payload: Write) {
        self.runs.insert(
            run,
            RunRow {
                lifecycle: Lifecycle::Active,
                effect: None,
                payload,
            },
        );
    }
}

impl Ledger for Wal {
    type Permit = Permit;
    type Run = i64;
    type Payload = Write;
    type Outcome = Vec<u8>;
    type Error = Denied;

    fn reserve(&mut self, permit: &Permit) -> Result<Reservation<Write, Vec<u8>>, Denied> {
        let row = self.runs.get_mut(&permit.run).ok_or(Denied)?;
        if row.lifecycle != Lifecycle::Active {
            return Err(Denied);
        }
        if let Some((id, outcome)) = &row.effect {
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
            domain: "host".to_owned(),
            run: permit.run,
            attempt: permit.fence.attempt,
            ordinal: 1,
        };
        let payload = Write {
            expected: row.payload.expected,
            body: row.payload.body.clone(),
        };
        row.effect = Some((id.clone(), None));
        Ok(Reservation::Dispatch(Invocation { id, payload }))
    }

    fn status(&self, run: &i64) -> Result<Status<Vec<u8>>, Denied> {
        let row = self.runs.get(run).ok_or(Denied)?;
        let effect = match &row.effect {
            None => Effect::Unsent,
            Some((id, outcome)) => match outcome {
                Some(outcome) => Effect::Settled(Receipt {
                    id: id.clone(),
                    outcome: outcome.clone(),
                }),
                None => Effect::InDoubt(id.clone()),
            },
        };
        Ok(Status {
            lifecycle: row.lifecycle,
            cancellation: Cancellation::None,
            effect,
        })
    }

    fn settle(&mut self, receipt: &Receipt<Vec<u8>>) -> Result<(), Denied> {
        let row = self.runs.get_mut(&receipt.id.run).ok_or(Denied)?;
        let (id, outcome) = row.effect.as_mut().ok_or(Denied)?;
        if *id != receipt.id {
            return Err(Denied);
        }
        match outcome {
            Some(existing) if *existing == receipt.outcome => Ok(()),
            Some(_) => Err(Denied),
            None => {
                *outcome = Some(receipt.outcome.clone());
                row.lifecycle = Lifecycle::Completed;
                Ok(())
            }
        }
    }
}

/// Durable suspension WAL; `Clone` simulates a restart reading committed
/// records from a fresh host instance.
#[derive(Clone, Default)]
struct Susp {
    rows: BTreeMap<EffectId, YieldCheckpoint>,
}

impl Suspension for Susp {
    type Error = Denied;

    fn suspend(&mut self, checkpoint: &YieldCheckpoint) -> Result<(), Denied> {
        if self.rows.contains_key(&checkpoint.id) {
            return Err(Denied);
        }
        self.rows.insert(checkpoint.id.clone(), checkpoint.clone());
        Ok(())
    }

    fn suspended(&self, id: &EffectId) -> Result<Option<YieldCheckpoint>, Denied> {
        Ok(self.rows.get(id).cloned())
    }

    fn release(&mut self, id: &EffectId) -> Result<(), Denied> {
        if self.rows.remove(id).is_none() {
            return Err(Denied);
        }
        Ok(())
    }
}

/// First-hand executor counting external dispatches.
#[derive(Default)]
struct Exec {
    calls: usize,
    receipts: BTreeMap<EffectId, Vec<u8>>,
}

impl Executor<Write, Vec<u8>> for Exec {
    fn execute(&mut self, operation: &Invocation<Write>) -> Option<Receipt<Vec<u8>>> {
        self.calls += 1;
        let outcome = format!("committed:{}", operation.payload.body).into_bytes();
        self.receipts.insert(operation.id.clone(), outcome.clone());
        Some(Receipt {
            id: operation.id.clone(),
            outcome,
        })
    }

    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Vec<u8>>> {
        self.receipts.get(id).map(|outcome| Receipt {
            id: id.clone(),
            outcome: outcome.clone(),
        })
    }
}

/// The gate/yield middleware: suspends approvals while ungranted and
/// model calls while quota is exhausted; every other effect passes on.
struct Gate {
    approval: bool,
    quota: bool,
}

impl EffectHandler<Write, Vec<u8>> for Gate {
    type Error = Denied;

    fn handle(
        &mut self,
        perform: &Perform<Write>,
        next: &mut dyn FnMut(&Perform<Write>) -> Result<Disposition<Vec<u8>>, Denied>,
    ) -> Result<Disposition<Vec<u8>>, Denied> {
        match perform.kind {
            EffectKind::RequestApproval if !self.approval => Ok(Disposition::Yielded(
                YieldReason::Approval,
                WakeCondition::ApprovalGranted,
                ContinuationToken::new(b"approval-cursor".to_vec()).unwrap(),
            )),
            EffectKind::CallModel if !self.quota => Ok(Disposition::Yielded(
                YieldReason::Quota,
                WakeCondition::QuotaAvailable,
                ContinuationToken::new(b"quota-cursor".to_vec()).unwrap(),
            )),
            _ => next(perform),
        }
    }
}

/// One in-memory host behind the public ports.
#[derive(Default)]
struct Host {
    caps: Caps,
    ledger: Wal,
    susp: Susp,
    exec: Exec,
}

fn fence() -> Fence {
    Fence {
        domain_epoch: 7,
        owner_epoch: 1,
        attempt: 1,
    }
}

fn write_payload() -> Write {
    Write {
        expected: 0,
        body: "v1".to_owned(),
    }
}

/// Approval yield commits the checkpoint, releases the slot and resumes
/// under the original `EffectId` after the generation check.
#[test]
fn approval_yield_releases_slot_and_resumes_after_restart() {
    let mut host = Host::default();
    host.ledger.admit(1, write_payload());
    let root = host.caps.root();
    let cap = host.caps.derive(&root, Rights::ALL).unwrap();
    let id = EffectId {
        domain: "host".to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };

    let mut tree = FrameTree::with_capacity(1);
    let frame = tree
        .spawn_root(Supervision::OneForOne, Rights::ALL)
        .unwrap();
    assert_eq!(tree.free(), 0);

    // The ungranted approval suspends before any dispatch happens.
    let request = Perform {
        id: id.clone(),
        kind: EffectKind::RequestApproval,
        fence: fence(),
        payload: write_payload(),
    };
    let mut gate = Gate {
        approval: false,
        quota: true,
    };
    let outcome = {
        let permit = host.caps.issue(&cap, &1, fence()).unwrap();
        let mut terminal = TerminalDispatch {
            ledger: &mut host.ledger,
            executor: &mut host.exec,
            permit: &permit,
        };
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut terminal];
        perform(&mut stack, &mut host.susp, &request).unwrap()
    };
    assert!(matches!(
        outcome,
        Disposition::Yielded(YieldReason::Approval, WakeCondition::ApprovalGranted, _)
    ));
    assert_eq!(host.exec.calls, 0);
    assert!(matches!(
        host.ledger.status(&1).unwrap().effect,
        Effect::Unsent
    ));

    // The durable checkpoint committed before the slot was released.
    let checkpoint = host.susp.suspended(&id).unwrap().unwrap();
    assert_eq!(checkpoint.id, id);
    assert_eq!(checkpoint.fence, fence());
    assert_eq!(checkpoint.reason, YieldReason::Approval);
    tree.suspend(frame).unwrap();
    assert_eq!(tree.free(), 1);
    assert_eq!(
        tree.state(frame),
        Some(orditela_core::FrameState::Suspended)
    );

    // A wrong event does not satisfy the persisted wake condition.
    assert!(matches!(
        resume(
            &mut host.caps,
            &host.susp,
            &cap,
            &id,
            &1,
            fence(),
            &WakeCondition::QuotaAvailable,
        )
        .unwrap(),
        Resumption::Pending
    ));

    // Restart: a fresh suspension store reads the committed checkpoint.
    host.susp = Susp {
        rows: host.susp.rows.clone(),
    };
    let resumed = resume(
        &mut host.caps,
        &host.susp,
        &cap,
        &id,
        &1,
        fence(),
        &WakeCondition::ApprovalGranted,
    )
    .unwrap();
    let Resumption::Resume {
        permit,
        continuation,
    } = resumed
    else {
        panic!("a live grant under the same epoch must resume")
    };
    // The resumed permit is bound to the same handle and the live generation.
    assert_eq!(
        (permit.cap, permit.generation),
        (cap.id, host.caps.generation)
    );
    assert_eq!(continuation.bytes(), b"approval-cursor");
    tree.wake(frame).unwrap();
    assert_eq!(tree.free(), 0);

    // The granted gate passes; the terminal settles under the original id.
    gate.approval = true;
    let outcome = {
        let mut terminal = TerminalDispatch {
            ledger: &mut host.ledger,
            executor: &mut host.exec,
            permit: &permit,
        };
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut terminal];
        perform(&mut stack, &mut host.susp, &request).unwrap()
    };
    let Disposition::Dispatched(Effect::Settled(receipt)) = outcome else {
        panic!("the resumed effect must dispatch and settle")
    };
    assert_eq!(receipt.id, id);
    assert_eq!(receipt.outcome, b"committed:v1");
    assert_eq!(host.exec.calls, 1);

    // The checkpoint is consumed only after settlement is durable.
    host.susp.release(&id).unwrap();
    assert!(host.susp.suspended(&id).unwrap().is_none());
    assert_eq!(
        host.ledger.status(&1).unwrap().lifecycle,
        Lifecycle::Completed
    );
}

/// Quota yield suspends identically; revocation while yielded expires the
/// resume without re-invoking the effect.
#[test]
fn quota_yield_and_revocation_while_yielded_expires() {
    let mut host = Host::default();
    host.ledger.admit(1, write_payload());
    let root = host.caps.root();
    let cap = host.caps.derive(&root, Rights::ALL).unwrap();
    let id = EffectId {
        domain: "host".to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };
    let request = Perform {
        id: id.clone(),
        kind: EffectKind::CallModel,
        fence: fence(),
        payload: write_payload(),
    };
    let mut gate = Gate {
        approval: true,
        quota: false,
    };
    let outcome = {
        let permit = host.caps.issue(&cap, &1, fence()).unwrap();
        let mut terminal = TerminalDispatch {
            ledger: &mut host.ledger,
            executor: &mut host.exec,
            permit: &permit,
        };
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut terminal];
        perform(&mut stack, &mut host.susp, &request).unwrap()
    };
    assert!(matches!(
        outcome,
        Disposition::Yielded(YieldReason::Quota, WakeCondition::QuotaAvailable, _)
    ));

    // No checkpoint exists under a foreign identity.
    let foreign = EffectId {
        domain: "host".to_owned(),
        run: 9,
        attempt: 1,
        ordinal: 1,
    };
    assert!(matches!(
        resume(
            &mut host.caps,
            &host.susp,
            &cap,
            &foreign,
            &9,
            fence(),
            &WakeCondition::QuotaAvailable,
        )
        .unwrap(),
        Resumption::Unknown
    ));

    // A stale domain epoch expires the checkpoint without dispatch.
    let stale = Fence {
        domain_epoch: 8,
        ..fence()
    };
    assert!(matches!(
        resume(
            &mut host.caps,
            &host.susp,
            &cap,
            &id,
            &1,
            stale,
            &WakeCondition::QuotaAvailable,
        )
        .unwrap(),
        Resumption::Expired
    ));

    // Revoked while yielded: the generation check fails and the effect is
    // never re-invoked. The host then records the expiry and releases.
    host.caps.revoke(&cap).unwrap();
    assert!(matches!(
        resume(
            &mut host.caps,
            &host.susp,
            &cap,
            &id,
            &1,
            fence(),
            &WakeCondition::QuotaAvailable,
        )
        .unwrap(),
        Resumption::Expired
    ));
    assert_eq!(host.exec.calls, 0);
    host.susp.release(&id).unwrap();
    assert!(host.susp.suspended(&id).unwrap().is_none());
}

/// The replay terminal reproduces a recorded production trace offline and
/// fabricates nothing for identities outside it.
#[test]
fn deterministic_replay_reproduces_the_recorded_trace() {
    let mut host = Host::default();
    host.ledger.admit(1, write_payload());
    let root = host.caps.root();
    let cap = host.caps.derive(&root, Rights::ALL).unwrap();
    let id = EffectId {
        domain: "host".to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };
    let request = Perform {
        id: id.clone(),
        kind: EffectKind::WriteArtifact,
        fence: fence(),
        payload: write_payload(),
    };

    // Production run through middleware and the real terminal.
    let mut gate = Gate {
        approval: true,
        quota: true,
    };
    let live = {
        let permit = host.caps.issue(&cap, &1, fence()).unwrap();
        let mut terminal = TerminalDispatch {
            ledger: &mut host.ledger,
            executor: &mut host.exec,
            permit: &permit,
        };
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut terminal];
        perform(&mut stack, &mut host.susp, &request).unwrap()
    };
    let Disposition::Dispatched(Effect::Settled(receipt)) = live else {
        panic!("the production terminal must settle")
    };

    // Replay: the same perform through the same middleware, replay terminal.
    let mut replay = DeterministicReplayHandler::<Vec<u8>, Denied>::new([(
        id.clone(),
        Effect::Settled(receipt.clone()),
    )]);
    let mut susp = Susp::default();
    let replayed = {
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut replay];
        perform(&mut stack, &mut susp, &request).unwrap()
    };
    let Disposition::Dispatched(Effect::Settled(echo)) = replayed else {
        panic!("the replay must reproduce the recorded outcome")
    };
    assert_eq!(echo, receipt);
    assert_eq!(host.exec.calls, 1); // the replay caused no second dispatch

    // An identity outside the trace is denied, never fabricated.
    let foreign = Perform {
        id: EffectId {
            domain: "host".to_owned(),
            run: 2,
            attempt: 1,
            ordinal: 1,
        },
        kind: EffectKind::WriteArtifact,
        fence: fence(),
        payload: write_payload(),
    };
    let denied = {
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut gate, &mut replay];
        perform(&mut stack, &mut susp, &foreign).unwrap()
    };
    assert!(matches!(denied, Disposition::Denied));
}

/// The execution tree enforces delegation narrowing, readiness acyclicity,
/// bounded slots and policy-bound supervision.
#[test]
fn execution_tree_narrows_rights_and_keeps_readiness_acyclic() {
    let mut tree = FrameTree::with_capacity(2);
    let root = tree
        .spawn_root(Supervision::OneForOne, Rights(0b1111))
        .unwrap();
    assert!(matches!(
        tree.spawn_root(Supervision::Temporary, Rights::ALL),
        Err(TreeError::Rooted)
    ));

    let child = tree
        .spawn(root, Supervision::Temporary, Rights(0b0011))
        .unwrap();
    assert_eq!(tree.free(), 0);
    // Widening is refused before the slot check.
    assert!(matches!(
        tree.spawn(root, Supervision::Temporary, Rights(0b10000)),
        Err(TreeError::Widening)
    ));
    assert!(matches!(
        tree.spawn(child, Supervision::Temporary, Rights(0b0001)),
        Err(TreeError::Exhausted)
    ));

    // Readiness stays acyclic; waiting confers no cancel authority.
    tree.depend(child, root).unwrap();
    assert!(matches!(tree.depend(root, child), Err(TreeError::Cycle)));
    assert!(matches!(tree.depend(root, root), Err(TreeError::Cycle)));
    assert!(tree.waits_on(child).unwrap().contains(&root));

    // Suspension releases the slot for other work; closing releases the
    // rest.
    tree.suspend(root).unwrap();
    assert_eq!(tree.free(), 1);
    let sibling = tree
        .spawn(child, Supervision::Temporary, Rights(0b0001))
        .unwrap();
    assert_eq!(tree.free(), 0);
    assert!(matches!(tree.wake(root), Err(TreeError::Exhausted)));
    tree.close(child).unwrap();
    tree.wake(root).unwrap();
    assert!(matches!(
        tree.state(sibling),
        Some(orditela_core::FrameState::Active)
    ));

    // Supervision stays bound to the frame's policy and nothing else.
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
    assert_eq!(tree.supervise(&Lead, root, &()), Some(Directive::Restart));
    assert_eq!(tree.supervise(&Lead, sibling, &()), Some(Directive::Stop));
}

/// The ceiling gate denies uncovered kinds before the terminal, an empty
/// stack has no implicit executor, and a duplicate checkpoint conflicts.
#[test]
fn ceiling_empty_stack_and_duplicate_checkpoint_refuse() {
    let mut host = Host::default();
    host.ledger.admit(1, write_payload());
    let root = host.caps.root();
    let cap = host.caps.derive(&root, Rights::ALL).unwrap();
    let id = EffectId {
        domain: "host".to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };
    let request = |kind: EffectKind| Perform {
        id: id.clone(),
        kind,
        fence: fence(),
        payload: write_payload(),
    };

    // Ceiling: only WriteArtifact is admitted below this handler.
    let mut ceiling = CeilingHandler::<Denied>::new(EffectKind::WriteArtifact.bit());
    {
        let permit = host.caps.issue(&cap, &1, fence()).unwrap();
        let mut terminal = TerminalDispatch {
            ledger: &mut host.ledger,
            executor: &mut host.exec,
            permit: &permit,
        };
        let mut stack: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 2] =
            [&mut ceiling, &mut terminal];
        assert!(matches!(
            perform(&mut stack, &mut host.susp, &request(EffectKind::CallModel)).unwrap(),
            Disposition::Denied
        ));
        assert_eq!(host.exec.calls, 0);
    }

    // An empty stack refuses: the kernel implies no executor.
    let mut empty: [&mut dyn EffectHandler<Write, Vec<u8>, Error = Denied>; 0] = [];
    assert!(matches!(
        perform(
            &mut empty,
            &mut host.susp,
            &request(EffectKind::WriteArtifact)
        )
        .unwrap(),
        Disposition::Denied
    ));

    // A second checkpoint under one identity conflicts, never overwrites.
    let checkpoint = YieldCheckpoint {
        id: id.clone(),
        fence: fence(),
        reason: YieldReason::Approval,
        wake: WakeCondition::ApprovalGranted,
        continuation: ContinuationToken::new(b"c".to_vec()).unwrap(),
    };
    host.susp.suspend(&checkpoint).unwrap();
    assert!(host.susp.suspend(&checkpoint).is_err());
}
