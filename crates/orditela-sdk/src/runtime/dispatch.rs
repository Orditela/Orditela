use super::*;
use orditela_core::{
    Cancellation, ContinuationToken, Disposition, Effect, EffectHandler, Executor, Invocation,
    Ledger, Lifecycle, Next, Receipt, Reservation, Status, Suspension, TerminalDispatch,
    WakeCondition, YieldCheckpoint, YieldReason, reconcile,
};

struct Journal<'a> {
    store: &'a mut dyn Store,
    rev: u64,
    task: &'a mut Task,
    catalog: &'a Catalog,
    loaded: &'a BTreeSet<String>,
}
impl Journal<'_> {
    fn persist(&mut self) -> Result<()> {
        save(
            self.store,
            &Task::key(self.task.pin.run),
            self.rev,
            self.task,
        )?;
        self.rev += 1;
        Ok(())
    }
    fn checkpoint(&self) -> YieldCheckpoint {
        YieldCheckpoint {
            id: self.task.pin.id(),
            fence: Fence {
                domain_epoch: self.task.pin.epoch,
                owner_epoch: self.task.pin.generation,
                attempt: 1,
            },
            reason: YieldReason::Approval,
            wake: WakeCondition::ApprovalGranted,
            continuation: ContinuationToken::new(self.task.effect.as_bytes()).unwrap(),
        }
    }
}
impl Suspension for Journal<'_> {
    type Error = Error;
    fn suspend(&mut self, checkpoint: &YieldCheckpoint) -> Result<()> {
        ensure(
            self.task.state == State::Ready && *checkpoint == self.checkpoint(),
            "invalid_checkpoint",
        )?;
        self.task.state = State::Yielded;
        self.persist()
    }
    fn suspended(&self, id: &EffectId) -> Result<Option<YieldCheckpoint>> {
        Ok(
            (self.task.state == State::Yielded && *id == self.task.pin.id())
                .then(|| self.checkpoint()),
        )
    }
    fn release(&mut self, id: &EffectId) -> Result<()> {
        // Reservation/stop replaces the checkpoint atomically; a separate
        // delete before reservation would open a crash window.
        ensure(self.suspended(id)?.is_none(), "still_yielded")
    }
}

impl Ledger for Journal<'_> {
    type Permit = Perform<Vec<u8>>;
    type Run = EffectId;
    type Payload = Vec<u8>;
    type Outcome = Vec<u8>;
    type Error = Error;
    fn reserve(&mut self, permit: &Self::Permit) -> Result<Reservation<Vec<u8>, Vec<u8>>> {
        let bound = self.task.pin.perform()?;
        ensure(
            permit.id == bound.id
                && permit.kind == bound.kind
                && permit.fence == bound.fence
                && permit.payload == bound.payload,
            "permit_mismatch",
        )?;
        if !matches!(self.task.state, State::Ready | State::Yielded) {
            return Ok(Reservation::Existing(self.status(&bound.id)?.effect));
        }
        // The same exclusive owner serializes grant changes and this CAS.
        self.catalog.authorize(&self.task.pin, self.loaded)?;
        ensure(!self.task.cancelled, "cancelled")?;
        self.task.state = State::InDoubt;
        self.persist()?;
        Ok(Reservation::Dispatch(Invocation {
            id: bound.id,
            payload: bound.payload,
        }))
    }
    fn status(&self, id: &EffectId) -> Result<Status<Vec<u8>>> {
        ensure(*id == self.task.pin.id(), "identity")?;
        let (lifecycle, effect) = match self.task.state {
            State::Ready => (Lifecycle::Admitted, Effect::Unsent),
            State::Yielded => (Lifecycle::Yielded, Effect::Unsent),
            State::InDoubt => (Lifecycle::Active, Effect::InDoubt(id.clone())),
            State::Settled => (
                Lifecycle::Completed,
                Effect::Settled(Receipt {
                    id: id.clone(),
                    outcome: self.task.outcome.as_ref().unwrap().as_bytes().to_vec(),
                }),
            ),
            State::Stopped => (Lifecycle::Stopped, Effect::Unsent),
        };
        let cancellation = if self.task.state == State::Stopped {
            Cancellation::ConfirmedStopped
        } else if self.task.cancelled {
            Cancellation::Requested
        } else {
            Cancellation::None
        };
        Ok(Status {
            lifecycle,
            cancellation,
            effect,
        })
    }
    fn settle(&mut self, receipt: &Receipt<Vec<u8>>) -> Result<()> {
        ensure(
            receipt.id == self.task.pin.id() && self.task.state == State::InDoubt,
            "receipt_mismatch",
        )?;
        self.task.outcome = Some(String::from_utf8(receipt.outcome.clone()).map_err(Error::other)?);
        self.task.state = State::Settled;
        self.persist()
    }
}

struct Port<'a> {
    pin: Pin,
    effect: String,
    exchange: &'a mut dyn FnMut(Value) -> Option<Value>,
}
impl Port<'_> {
    fn request(&mut self, event: &str, id: &EffectId) -> Option<Receipt<Vec<u8>>> {
        if *id != self.pin.id() {
            return None;
        }
        let mut value = serde_json::to_value(&self.pin).ok()?;
        value["event"] = json!(event);
        value["effect"] = json!(self.effect);
        let answer = (self.exchange)(value)?;
        if answer.get("effect")?.as_str()? != self.effect {
            return None;
        }
        Some(Receipt {
            id: id.clone(),
            outcome: answer.get("outcome")?.as_str()?.as_bytes().to_vec(),
        })
    }
}
impl Executor<Vec<u8>, Vec<u8>> for Port<'_> {
    fn execute(&mut self, op: &Invocation<Vec<u8>>) -> Option<Receipt<Vec<u8>>> {
        if op.payload != encoded(&self.pin).ok()? {
            return None;
        }
        self.request("dispatch", &op.id)
    }
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Vec<u8>>> {
        self.request("lookup", id)
    }
}

struct Approval(ContinuationToken);
impl EffectHandler<Vec<u8>, Vec<u8>> for Approval {
    type Error = Error;
    fn handle(
        &mut self,
        _: &Perform<Vec<u8>>,
        _: Next<'_, Vec<u8>, Vec<u8>, Error>,
    ) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Yielded(
            YieldReason::Approval,
            WakeCondition::ApprovalGranted,
            self.0.clone(),
        ))
    }
}
struct Gate<'a> {
    catalog: &'a Catalog,
    loaded: &'a BTreeSet<String>,
    pin: &'a Pin,
}
impl EffectHandler<Vec<u8>, Vec<u8>> for Gate<'_> {
    type Error = Error;
    fn handle(
        &mut self,
        p: &Perform<Vec<u8>>,
        next: Next<'_, Vec<u8>, Vec<u8>, Error>,
    ) -> Result<Disposition<Vec<u8>>> {
        self.catalog.authorize(self.pin, self.loaded)?;
        ensure(
            p.id == self.pin.id() && p.payload == encoded(self.pin)?,
            "identity",
        )?;
        next(p)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn drive(
    app: &mut App<Error>,
    store: &mut dyn Store,
    rev: u64,
    mut task: Task,
    catalog: &Catalog,
    loaded: &BTreeSet<String>,
    cmd: Command,
    exchange: &mut dyn FnMut(Value) -> Option<Value>,
) -> Result<Value> {
    let pin = task.pin.clone();
    let perform = pin.perform()?;
    let mut port = Port {
        pin: pin.clone(),
        effect: task.effect.clone(),
        exchange,
    };
    let mut journal = Journal {
        store,
        rev,
        task: &mut task,
        catalog,
        loaded,
    };
    if matches!(cmd, Command::Recover { .. }) {
        // Read-only receipt lookup remains legal after revocation; it never
        // prepares a plugin or grants a new call.
        reconcile(&mut journal, &mut port, &perform.id)?;
        return task.view();
    }
    let mut gate = Gate {
        catalog,
        loaded,
        pin: &pin,
    };
    if matches!(cmd, Command::Yield { .. }) {
        let mut approval = Approval(journal.checkpoint().continuation);
        let result =
            app.session
                .perform_pinned(&perform, &mut [&mut gate], &mut approval, &mut journal)?;
        ensure(matches!(result, Disposition::Yielded(..)), "denied")?;
        return task.view();
    }
    let (binding, resume) = match cmd {
        Command::Execute { binding, .. } => (binding, false),
        Command::Resume { binding, .. } => (binding, true),
        _ => return Err(Error::other("invalid_command")),
    };
    ensure(binding == pin.binding, "binding_mismatch")?;
    if !matches!(journal.task.state, State::Ready | State::Yielded) {
        return task.view();
    }
    let checkpoint = journal.suspended(&perform.id)?;
    ensure(resume == checkpoint.is_some(), "invalid_transition")?;
    if let Some(saved) = checkpoint {
        ensure(
            saved.fence == perform.fence
                && saved.continuation.bytes() == port.effect.as_bytes()
                && saved.wake.satisfied_by(&WakeCondition::ApprovalGranted),
            "invalid_checkpoint",
        )?;
    }
    let mut terminal = TerminalDispatch {
        ledger: &mut journal,
        executor: &mut port,
        permit: &perform,
    };
    // This final stack has no yielding handler. Only the approval stack
    // above may checkpoint the run.
    let result = app.session.perform_pinned(
        &perform,
        &mut [&mut gate],
        &mut terminal,
        &mut app.suspensions,
    )?;
    ensure(matches!(result, Disposition::Dispatched(_)), "denied")?;
    task.view()
}
