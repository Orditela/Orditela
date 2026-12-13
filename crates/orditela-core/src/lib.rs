//! Brokered effect dispatch and recovery plus the public port contracts an
//! embedder binds: authority (`Authority`, `Rights`, `Fence`), durable state
//! (`Ledger`, `Lifecycle`, `Cancellation`, `Status`), lifecycle supervision
//! (`Supervisor`, `Supervision`, `Directive`), optimistic artifact commits
//! (`Cas`, `Verdict`), the execution tree (`FrameTree`), the algebraic
//! effect vocabulary and composable host
//! `EffectHandler` stack (`Perform`, `Disposition`, `TerminalDispatch`,
//! `DeterministicReplayHandler`) and the durable `Yield`/`Resume` state
//! machine (`Suspension`, `YieldCheckpoint`, `resume`) and deterministic
//! memory governance (`HostMemoryBudget`, `MemoryBalancer`). No process,
//! database, transport or product is required by the core; ledger,
//! executor, suspension and host measurement implementations are trusted ports.
#![forbid(unsafe_code)]

pub mod memory;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::marker::PhantomData;

/// A locator for one operation, never authority to perform it.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EffectId {
    pub domain: String,
    pub run: i64,
    pub attempt: i64,
    pub ordinal: i64,
}

#[derive(Debug)]
pub struct Invocation<P> {
    pub id: EffectId,
    pub payload: P,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt<R> {
    pub id: EffectId,
    pub outcome: R,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Effect<R> {
    Unsent,
    InDoubt(EffectId),
    Settled(Receipt<R>),
}

/// Run lifecycle: `Admitted → Active ↔ Yielded → Completed | Failed | Stopped`.
/// `Yielded` is a suspension checkpoint that releases the worker, not a stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    Admitted,
    Active,
    Yielded,
    Completed,
    Failed,
    Stopped,
}

/// Cancellation progress. `Requested` is never a confirmation, and a settled
/// effect racing a request remains `Settled`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cancellation {
    None,
    Requested,
    ExecutorAck,
    ConfirmedStopped,
}

/// The three orthogonal durable truths of one run — lifecycle, cancellation
/// and effect record — as a single consistent read. Observing them mutates
/// nothing; process exit and observer disconnect are not evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status<R> {
    pub lifecycle: Lifecycle,
    pub cancellation: Cancellation,
    pub effect: Effect<R>,
}

/// Monotonic fencing tuple checked at every commit boundary. The ordering is
/// total: a stale owner always orders below the live domain fence and can
/// never win a later commit.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Fence {
    pub domain_epoch: i64,
    pub owner_epoch: i64,
    pub attempt: i64,
}

/// Delegable rights as a bit set. Attenuation may only remove bits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rights(pub u64);

impl Rights {
    /// Every delegable right; the mask of a fresh root grant.
    pub const ALL: Rights = Rights(u64::MAX);

    /// True when `narrowed` holds no bit outside `self`.
    pub fn covers(self, narrowed: Rights) -> bool {
        narrowed.0 & !self.0 == 0
    }
}

impl std::ops::BitOr for Rights {
    type Output = Rights;

    /// Union of delegable rights, e.g. `REVIEW | PUBLISH`.
    fn bitor(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }
}

/// Identity and grant policy behind opaque capability handles. A handle is
/// broker-issued and never caller-constructible; a derived handle never
/// exceeds its parent's rights, and one generational revocation invalidates a
/// slot with every handle derived from it at one serialization point.
pub trait Authority {
    /// The opaque capability handle (`CapId`) this broker issues.
    type Cap;
    /// The single-dispatch candidate a [`Ledger`] consumes at `reserve`.
    type Permit;
    /// The run locator a permit is bound to; matches the ledger's `Run`.
    type Run;
    type Error;

    /// Mint a narrower handle; refuse a mask the parent's rights do not cover.
    fn derive(&mut self, parent: &Self::Cap, rights: Rights) -> Result<Self::Cap, Self::Error>;

    /// Invalidate `cap` and every handle derived from it in O(1).
    fn revoke(&mut self, cap: &Self::Cap) -> Result<(), Self::Error>;

    /// Mint the dispatch candidate for `run` bound to `fence` under the live
    /// grant generation. Revoked, cancelled or superseded grants are refused,
    /// never queued.
    fn issue(
        &mut self,
        cap: &Self::Cap,
        run: &Self::Run,
        fence: Fence,
    ) -> Result<Self::Permit, Self::Error>;
}

/// OTP lifecycle policy bound to one supervised frame. Supervision is
/// ownership for restart and draining only; readiness dependencies and
/// delegated rights never pass through it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Supervision {
    /// The faulted frame alone is decided; siblings keep their ownership.
    OneForOne,
    /// The faulted frame and every frame it owns are decided together.
    RestForOne,
    /// The frame is never restarted; any exit ends its ownership.
    Temporary,
}

/// One supervising decision for a reported exit. `Restart` takes a clean
/// worker from standby for the decided scope; `Drain` closes admissions while
/// preserving in-flight `InDoubt` receipt routes; `Escalate` reports the
/// fault one level up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Directive {
    Restart,
    Drain,
    Stop,
    Escalate,
}

/// Lifecycle owner for a supervised subtree. It maps an observed exit to one
/// directive under the frame's bound policy; it spawns no processes, opens no
/// resources and grants no authority.
pub trait Supervisor {
    /// Identity of one supervised frame.
    type Frame;
    /// The observed exit or fault report.
    type Exit;
    /// Decide containment for `exit` under `policy`.
    fn decide(&self, frame: &Self::Frame, policy: Supervision, exit: &Self::Exit) -> Directive;
}

/// The authoritative verdict of one conditional commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// The proposal committed as this new immutable revision.
    Committed(i64),
    /// A newer revision already exists; reports it and preserves it.
    Conflict(i64),
}

/// Optimistic-concurrency artifact port: `CAS(artifact, expected, bytes)`.
/// The commit and its verdict are one durable decision; a stale proposal
/// changes nothing and never rewrites immutable bytes. Knowing an artifact
/// identity is not a read or write grant — the broker checks authority before
/// consulting this port.
pub trait Cas {
    /// Store-facing identity of one artifact.
    type Artifact: ?Sized;
    /// Committed bytes representation.
    type Bytes;
    type Error;

    /// Commit the next revision iff `expected` equals the live revision.
    fn commit(
        &mut self,
        artifact: &Self::Artifact,
        expected: i64,
        bytes: Self::Bytes,
    ) -> Result<Verdict, Self::Error>;

    /// The exact committed bytes of one revision, if present. Never repairs
    /// or rewrites.
    fn read(
        &self,
        artifact: &Self::Artifact,
        revision: i64,
    ) -> Result<Option<Self::Bytes>, Self::Error>;
}

pub enum Reservation<P, R> {
    /// The first caller, after a durable marker and current authority check.
    Dispatch(Invocation<P>),
    Existing(Effect<R>),
}

/// The durable state port: the WAL ledger an embedder injects. Implementations
/// serialize admission, revocation and settlement at one boundary.
pub trait Ledger {
    type Permit;
    type Run;
    type Payload;
    type Outcome;
    type Error;

    /// Order grant revocation, ownership and dispatch admission at one boundary.
    /// After returning `Dispatch`, this identity must never be released again.
    fn reserve(
        &mut self,
        permit: &Self::Permit,
    ) -> Result<Reservation<Self::Payload, Self::Outcome>, Self::Error>;
    /// Return the durable status; process exit and observer disconnect are
    /// not evidence.
    fn status(&self, run: &Self::Run) -> Result<Status<Self::Outcome>, Self::Error>;
    /// Settle only the matching reserved effect. Reject contradictory evidence.
    fn settle(&mut self, receipt: &Receipt<Self::Outcome>) -> Result<(), Self::Error>;
}

pub trait Executor<P, R> {
    /// `None` is a lost or unprovable outcome, not a retry instruction.
    fn execute(&mut self, operation: &Invocation<P>) -> Option<Receipt<R>>;
    /// Lookup must not create, resubmit or repair an operation by writing it again.
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<R>>;
}

fn accept<L: Ledger>(
    ledger: &mut L,
    expected: EffectId,
    evidence: Option<Receipt<L::Outcome>>,
) -> Result<Effect<L::Outcome>, L::Error> {
    match evidence {
        Some(receipt) if receipt.id == expected => {
            ledger.settle(&receipt)?;
            Ok(Effect::Settled(receipt))
        }
        _ => Ok(Effect::InDoubt(expected)),
    }
}

/// The only path that may invoke an external effect. An existing reservation
/// returns its recorded state; it cannot obtain a second invocation.
pub fn submit<L, E>(
    ledger: &mut L,
    executor: &mut E,
    permit: &L::Permit,
) -> Result<Effect<L::Outcome>, L::Error>
where
    L: Ledger,
    E: Executor<L::Payload, L::Outcome>,
{
    match ledger.reserve(permit)? {
        Reservation::Existing(effect) => Ok(effect),
        Reservation::Dispatch(op) => {
            let evidence = executor.execute(&op);
            accept(ledger, op.id, evidence)
        }
    }
}

/// Read back an uncertain effect by its original identity, without resubmission.
pub fn reconcile<L, E>(
    ledger: &mut L,
    executor: &mut E,
    run: &L::Run,
) -> Result<Effect<L::Outcome>, L::Error>
where
    L: Ledger,
    E: Executor<L::Payload, L::Outcome>,
{
    match ledger.status(run)?.effect {
        Effect::InDoubt(id) => {
            let evidence = executor.lookup(&id);
            accept(ledger, id, evidence)
        }
        known => Ok(known),
    }
}

/// Identity of one frame inside a session's execution tree.
pub type FrameId = u64;

/// Whether a frame currently holds a worker/concurrency slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameState {
    /// Holds a concurrency slot.
    Active,
    /// Its yield checkpoint committed durably; the slot is released.
    Suspended,
    /// Terminally finished; holds no slot and spawns no children.
    Closed,
}

/// A structural refusal inside the execution tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeError {
    /// No concurrency slot is free for a new or resumed frame.
    Exhausted,
    /// Child rights exceed the parent grant: delegation narrows only.
    Widening,
    /// The readiness edge would close a dependency cycle.
    Cycle,
    /// A root frame already exists in this session's tree.
    Rooted,
    /// The frame is unknown, closed or in the wrong state.
    Unknown,
    /// The caller holds no supervision ownership over the target — a
    /// readiness edge confers no cancel right.
    Foreign,
    /// The frame's subtree is under a cancellation request; it admits no
    /// new work and cannot resume.
    Cancelled,
}

struct FrameRow {
    supervision: Supervision,
    rights: Rights,
    state: FrameState,
    parent: Option<FrameId>,
    children: BTreeSet<FrameId>,
    waits_on: BTreeSet<FrameId>,
    cancel_requested: bool,
}

/// One session's execution tree: the three orthogonal frame relations —
/// delegation (rights only narrow), a bound supervision policy, and an
/// acyclic readiness graph — plus the bounded worker slots its active
/// frames hold. Waiting on a producer confers no right to cancel it, and
/// the tree itself spawns no process and grants no authority.
pub struct FrameTree {
    capacity: usize,
    active: usize,
    next: FrameId,
    rows: BTreeMap<FrameId, FrameRow>,
}

impl FrameTree {
    /// A tree whose active frames may hold at most `slots` worker slots.
    pub fn with_capacity(slots: usize) -> Self {
        Self {
            capacity: slots,
            active: 0,
            next: 0,
            rows: BTreeMap::new(),
        }
    }

    /// Admit the session's root frame. A tree has exactly one root.
    pub fn spawn_root(
        &mut self,
        supervision: Supervision,
        rights: Rights,
    ) -> Result<FrameId, TreeError> {
        if self
            .rows
            .values()
            .any(|row| row.state != FrameState::Closed)
            || self.next > 0
        {
            return Err(TreeError::Rooted);
        }
        self.admit_frame(supervision, rights, None)
    }

    /// Admit a child frame under `parent`'s supervision. Its rights must
    /// be covered by the parent's — delegation narrows only — a free
    /// slot must exist, and a cancelled subtree admits no new work.
    pub fn spawn(
        &mut self,
        parent: FrameId,
        supervision: Supervision,
        rights: Rights,
    ) -> Result<FrameId, TreeError> {
        let row = self.rows.get(&parent).ok_or(TreeError::Unknown)?;
        if row.state == FrameState::Closed {
            return Err(TreeError::Unknown);
        }
        if row.cancel_requested {
            return Err(TreeError::Cancelled);
        }
        if !row.rights.covers(rights) {
            return Err(TreeError::Widening);
        }
        let frame = self.admit_frame(supervision, rights, Some(parent))?;
        self.rows
            .get_mut(&parent)
            .ok_or(TreeError::Unknown)?
            .children
            .insert(frame);
        Ok(frame)
    }

    /// Record that `frame` waits on `producer`. Readiness forms an acyclic
    /// graph; an edge that would close a cycle is refused. The edge confers
    /// observation only — never the right to cancel the producer.
    pub fn depend(&mut self, frame: FrameId, producer: FrameId) -> Result<(), TreeError> {
        let parent = self.rows.get(&producer).ok_or(TreeError::Unknown)?;
        if parent.state == FrameState::Closed {
            return Err(TreeError::Unknown);
        }
        if frame == producer || self.reaches(producer, frame) {
            return Err(TreeError::Cycle);
        }
        let row = self.rows.get_mut(&frame).ok_or(TreeError::Unknown)?;
        if row.state == FrameState::Closed {
            return Err(TreeError::Unknown);
        }
        row.waits_on.insert(producer);
        Ok(())
    }

    /// Release a frame's slot after its yield checkpoint committed durably.
    /// A suspended frame keeps its rights and readiness edges; it simply
    /// stops occupying a worker.
    pub fn suspend(&mut self, frame: FrameId) -> Result<(), TreeError> {
        let row = self.rows.get_mut(&frame).ok_or(TreeError::Unknown)?;
        match row.state {
            FrameState::Active => {
                row.state = FrameState::Suspended;
                self.active -= 1;
                Ok(())
            }
            _ => Err(TreeError::Unknown),
        }
    }

    /// Re-activate a suspended frame under a fresh slot for resume. A
    /// frame under a cancellation request cannot resume.
    pub fn wake(&mut self, frame: FrameId) -> Result<(), TreeError> {
        let row = self.rows.get(&frame).ok_or(TreeError::Unknown)?;
        if row.state != FrameState::Suspended {
            return Err(TreeError::Unknown);
        }
        if row.cancel_requested {
            return Err(TreeError::Cancelled);
        }
        if self.active >= self.capacity {
            return Err(TreeError::Exhausted);
        }
        let row = self.rows.get_mut(&frame).ok_or(TreeError::Unknown)?;
        row.state = FrameState::Active;
        self.active += 1;
        Ok(())
    }

    /// Terminally close a frame; a still-active frame releases its slot.
    pub fn close(&mut self, frame: FrameId) -> Result<(), TreeError> {
        let row = self.rows.get_mut(&frame).ok_or(TreeError::Unknown)?;
        match row.state {
            FrameState::Closed => Err(TreeError::Unknown),
            FrameState::Active => {
                self.active -= 1;
                row.state = FrameState::Closed;
                Ok(())
            }
            FrameState::Suspended => {
                row.state = FrameState::Closed;
                Ok(())
            }
        }
    }

    /// The supervising decision for an observed exit under the frame's
    /// bound policy. The tree decides nothing by itself: containment is
    /// the bound [`Supervisor`]'s answer.
    pub fn supervise<S: Supervisor<Frame = FrameId>>(
        &self,
        supervisor: &S,
        frame: FrameId,
        exit: &S::Exit,
    ) -> Option<Directive> {
        let row = self.rows.get(&frame)?;
        Some(supervisor.decide(&frame, row.supervision, exit))
    }

    /// Slots currently free for new or resumed frames.
    pub fn free(&self) -> usize {
        self.capacity - self.active
    }

    /// The frame's current occupancy state, if the frame exists.
    pub fn state(&self, frame: FrameId) -> Option<FrameState> {
        self.rows.get(&frame).map(|row| row.state)
    }

    /// The rights ceiling the frame was delegated.
    pub fn rights(&self, frame: FrameId) -> Option<Rights> {
        self.rows.get(&frame).map(|row| row.rights)
    }

    /// The frames `frame` waits on. Observation, not cancellation.
    pub fn waits_on(&self, frame: FrameId) -> Option<&BTreeSet<FrameId>> {
        self.rows.get(&frame).map(|row| &row.waits_on)
    }

    /// A read snapshot of every frame row, for observers like the ADP
    /// inspection socket. Mutates nothing and confers no authority.
    pub fn snapshot(&self) -> Vec<FrameSnapshot> {
        self.rows
            .iter()
            .map(|(id, row)| FrameSnapshot {
                id: *id,
                parent: row.parent,
                state: row.state,
                supervision: row.supervision,
                rights: row.rights,
                waits_on: row.waits_on.iter().copied().collect(),
                cancel_requested: row.cancel_requested,
            })
            .collect()
    }

    /// Request cancellation of `target`'s supervised subtree. Only the
    /// host or a supervision ancestor of `target` may request it — a
    /// readiness edge or a shared producer confers no cancel right. Every
    /// affected frame is marked cancel-requested and reported with the
    /// durable stop state `proof` supplies for it; the tree itself
    /// infers nothing from process exit or silence.
    pub fn cancel<E>(
        &mut self,
        caller: CancelBy,
        target: FrameId,
        proof: impl Fn(FrameId) -> StopState<E>,
    ) -> Result<CancelReport<E>, TreeError> {
        let row = self.rows.get(&target).ok_or(TreeError::Unknown)?;
        if row.state == FrameState::Closed {
            return Err(TreeError::Unknown);
        }
        match caller {
            CancelBy::Host => {}
            CancelBy::Frame(caller) if self.owns(caller, target) => {}
            CancelBy::Frame(_) => return Err(TreeError::Foreign),
        }
        let mut affected = BTreeSet::new();
        let mut stack = vec![target];
        while let Some(id) = stack.pop() {
            if !affected.insert(id) {
                continue;
            }
            if let Some(row) = self.rows.get_mut(&id) {
                if row.state != FrameState::Closed {
                    row.cancel_requested = true;
                }
                stack.extend(row.children.iter().copied());
            }
        }
        let frames = affected.into_iter().map(|id| (id, proof(id))).collect();
        Ok(CancelReport { frames })
    }

    fn admit_frame(
        &mut self,
        supervision: Supervision,
        rights: Rights,
        parent: Option<FrameId>,
    ) -> Result<FrameId, TreeError> {
        if self.active >= self.capacity {
            return Err(TreeError::Exhausted);
        }
        self.next += 1;
        let id = self.next;
        self.rows.insert(
            id,
            FrameRow {
                supervision,
                rights,
                state: FrameState::Active,
                parent,
                children: BTreeSet::new(),
                waits_on: BTreeSet::new(),
                cancel_requested: false,
            },
        );
        self.active += 1;
        Ok(id)
    }

    /// Whether `owner` is `frame` itself or one of its supervision
    /// ancestors. Ownership follows the delegation chain only — never a
    /// readiness edge.
    fn owns(&self, owner: FrameId, frame: FrameId) -> bool {
        let mut cursor = Some(frame);
        while let Some(id) = cursor {
            if id == owner {
                return true;
            }
            cursor = self.rows.get(&id).and_then(|row| row.parent);
        }
        false
    }

    /// Whether `from` reaches `to` through readiness edges; used to keep
    /// the dependency graph acyclic.
    fn reaches(&self, from: FrameId, to: FrameId) -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(current) = stack.pop() {
            if current == to {
                return true;
            }
            if !seen.insert(current) {
                continue;
            }
            if let Some(row) = self.rows.get(&current) {
                stack.extend(row.waits_on.iter().copied());
            }
        }
        false
    }
}

/// One frame row as an observer sees it — the ADP execution-tree
/// projection. Read-only; it carries no capability.
#[derive(Clone, Debug)]
pub struct FrameSnapshot {
    /// The frame identity.
    pub id: FrameId,
    /// The supervising parent, `None` on the root.
    pub parent: Option<FrameId>,
    /// The current worker-slot occupancy.
    pub state: FrameState,
    /// The bound supervision policy.
    pub supervision: Supervision,
    /// The rights ceiling the frame was delegated.
    pub rights: Rights,
    /// The readiness producers this frame waits on.
    pub waits_on: BTreeSet<FrameId>,
    /// Whether the subtree is under a cancellation request.
    pub cancel_requested: bool,
}

/// Who requests a frame cancellation: the supervising host itself, or a
/// frame exercising supervision ownership. An observer and a readiness
/// dependent are neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelBy {
    /// The host owning the session's supervision root.
    Host,
    /// A frame; it may cancel only itself or its supervised descendants.
    Frame(FrameId),
}

/// One supervised frame's adjudicated stop state, supplied by the durable
/// ledger — never inferred from process exit, silence or the parent's own
/// acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopState<E> {
    /// The frame's stop is durably confirmed.
    Confirmed,
    /// Cancellation was requested; the frame has not confirmed its stop.
    Requested,
    /// The frame may have performed an external effect whose outcome
    /// cannot be proven. The subtree is never reported stopped over this.
    InDoubt(E),
}

/// What a cancellation request reports for the affected subtree: every
/// frame cancellation was marked on, with its own adjudicated stop state.
/// The subtree is stopped only when every frame in it confirmed.
#[derive(Clone, Debug)]
pub struct CancelReport<E> {
    frames: BTreeMap<FrameId, StopState<E>>,
}

impl<E> CancelReport<E> {
    /// Every affected frame and its adjudicated stop state.
    pub fn frames(&self) -> &BTreeMap<FrameId, StopState<E>> {
        &self.frames
    }

    /// True only when every affected frame confirmed its stop. A merely
    /// requested or in-doubt child can never be elided into "stopped".
    pub fn stopped(&self) -> bool {
        self.frames
            .values()
            .all(|state| matches!(state, StopState::Confirmed))
    }

    /// The frames whose stop is not yet proven — requested or in doubt.
    pub fn unconfirmed(&self) -> impl Iterator<Item = FrameId> + '_ {
        self.frames
            .iter()
            .filter(|(_, state)| !matches!(state, StopState::Confirmed))
            .map(|(frame, _)| *frame)
    }
}

/// The typed vocabulary of privileged or external boundary crossings a
/// participant may perform — each is an algebraic effect raised across the
/// host boundary and intercepted by the handler stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectKind {
    /// A model invocation; typically paid and non-repeatable.
    CallModel,
    /// A tool or MCP call.
    CallTool,
    /// A read of workspace state.
    ReadWorkspace,
    /// A conditional artifact write.
    WriteArtifact,
    /// A human approval request.
    RequestApproval,
    /// Delegation of bounded authority to a child frame.
    SpawnFrame,
    /// Emission of an observability record.
    EmitMetric,
}

impl EffectKind {
    /// The single bit identifying this kind in a ceiling mask.
    pub fn bit(self) -> u64 {
        1u64 << (self as u64)
    }
}

/// One performed algebraic effect: the host-admitted identity, the fence
/// active at perform time, the kind of boundary crossing and its payload.
/// The identity is durable — a yield checkpoint preserves it exactly, and
/// a resumed effect continues under it.
#[derive(Clone, Debug)]
pub struct Perform<P> {
    pub id: EffectId,
    pub kind: EffectKind,
    pub fence: Fence,
    pub payload: P,
}

/// Why a handler suspended an effect instead of answering it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum YieldReason {
    /// Human approval is required before the effect may dispatch.
    Approval,
    /// A quota or budget must be replenished first.
    Quota,
    /// An upstream artifact revision must publish first.
    Artifact,
    /// A wall-clock deadline must pass first.
    Deadline,
}

/// The named event required to resume a yielded effect, paired with the
/// authority-epoch check before execution continues.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WakeCondition {
    /// The pending human approval was granted.
    ApprovalGranted,
    /// The exhausted quota was replenished.
    QuotaAvailable,
    /// The awaited artifact reached at least this revision.
    ArtifactPublished(i64),
    /// The awaited deadline was reached.
    DeadlineReached,
}

impl WakeCondition {
    /// Whether a delivered event satisfies the persisted condition. An
    /// artifact wake fires at or after the required revision.
    pub fn satisfied_by(&self, event: &WakeCondition) -> bool {
        match (self, event) {
            (Self::ArtifactPublished(required), Self::ArtifactPublished(at)) => at >= required,
            _ => self == event,
        }
    }
}

/// The bounded opaque continuation persisted with a yield checkpoint. The
/// kernel bounds it so a suspension record stays a checkpoint, never an
/// arbitrary state dump.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationToken(Vec<u8>);

impl ContinuationToken {
    /// The largest continuation the kernel will durably persist.
    pub const BOUND: usize = 4096;

    /// Wrap `bytes`; refuses anything beyond [`Self::BOUND`].
    pub fn new(bytes: impl Into<Vec<u8>>) -> Option<Self> {
        let bytes = bytes.into();
        if bytes.len() <= Self::BOUND {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// The persisted continuation bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The durable suspension checkpoint: the original effect identity, the
/// fence active at yield, the wake condition and the bounded continuation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct YieldCheckpoint {
    pub id: EffectId,
    pub fence: Fence,
    pub reason: YieldReason,
    pub wake: WakeCondition,
    pub continuation: ContinuationToken,
}

/// The WAL port that durably commits yield checkpoints. One record exists
/// per original `EffectId`; the checkpoint is committed before the worker
/// slot is released and consumed only after the adjudicated outcome is
/// itself durable.
pub trait Suspension {
    type Error;

    /// Commit the checkpoint atomically. A second record under the same
    /// identity is a conflict, never a silent overwrite.
    fn suspend(&mut self, checkpoint: &YieldCheckpoint) -> Result<(), Self::Error>;

    /// Read the checkpoint recorded under `id`, if any.
    fn suspended(&self, id: &EffectId) -> Result<Option<YieldCheckpoint>, Self::Error>;

    /// Consume the checkpoint once the adjudicated outcome is durable —
    /// settlement on resume, a denial or stop record on expiry.
    fn release(&mut self, id: &EffectId) -> Result<(), Self::Error>;
}

/// What the handler stack decided for one performed effect.
#[derive(Clone, Debug)]
pub enum Disposition<R> {
    /// The terminal handler dispatched the effect; a lost reply keeps the
    /// record `InDoubt` — it is never rewritten to success.
    Dispatched(Effect<R>),
    /// Refused before external dispatch under policy or authority.
    Denied,
    /// Suspended: the kernel commits the checkpoint before the worker
    /// slot is released.
    Yielded(YieldReason, WakeCondition, ContinuationToken),
}

/// The remainder of a handler stack, handed to each `EffectHandler` so
/// it may invoke or short-circuit the dispatch.
pub type Next<'a, P, R, E> = &'a mut dyn FnMut(&Perform<P>) -> Result<Disposition<R>, E>;

/// A composable host-side interceptor in the effect dispatch path.
/// Handlers observe, gate, meter, suspend or fulfill effects without
/// altering kernel invariants; the last handler in a stack is the
/// terminal executor or a deterministic replay. All handlers of one
/// stack share the host's error type `E`.
pub trait EffectHandler<P, R> {
    type Error;

    /// Handle `perform`; calling `next` invokes the remainder of the
    /// stack, not calling it short-circuits the dispatch.
    fn handle(
        &mut self,
        perform: &Perform<P>,
        next: Next<'_, P, R, Self::Error>,
    ) -> Result<Disposition<R>, Self::Error>;
}

fn step<P, R, E>(
    handlers: &mut [&mut dyn EffectHandler<P, R, Error = E>],
    perform: &Perform<P>,
) -> Result<Disposition<R>, E> {
    let Some((head, rest)) = handlers.split_first_mut() else {
        return Ok(Disposition::Denied);
    };
    head.handle(perform, &mut |p| step(rest, p))
}

/// Drive `perform` through the ordered handler stack. An empty stack
/// refuses — there is no implicit executor. A `Yielded` decision is
/// committed to the suspension port under the original `EffectId` before
/// it is returned, so the worker slot is released only after the
/// checkpoint is durable.
pub fn perform<P, R, S, E>(
    handlers: &mut [&mut dyn EffectHandler<P, R, Error = E>],
    suspensions: &mut S,
    perform: &Perform<P>,
) -> Result<Disposition<R>, E>
where
    S: Suspension<Error = E>,
{
    match step(handlers, perform)? {
        Disposition::Yielded(reason, wake, continuation) => {
            suspensions.suspend(&YieldCheckpoint {
                id: perform.id.clone(),
                fence: perform.fence,
                reason,
                wake: wake.clone(),
                continuation: continuation.clone(),
            })?;
            Ok(Disposition::Yielded(reason, wake, continuation))
        }
        done => Ok(done),
    }
}

/// Declarative ceiling middleware: effect kinds outside the bound mask are
/// denied before any deeper handler sees them. `E` is the stack's shared
/// error type; the gate itself never fails.
pub struct CeilingHandler<E> {
    mask: u64,
    error: PhantomData<E>,
}

impl<E> CeilingHandler<E> {
    /// Permit exactly the kinds set in `mask` (see [`EffectKind::bit`]).
    pub fn new(mask: u64) -> Self {
        Self {
            mask,
            error: PhantomData,
        }
    }
}

impl<P, R, E> EffectHandler<P, R> for CeilingHandler<E> {
    type Error = E;

    fn handle(
        &mut self,
        perform: &Perform<P>,
        next: &mut dyn FnMut(&Perform<P>) -> Result<Disposition<R>, E>,
    ) -> Result<Disposition<R>, E> {
        if perform.kind.bit() & self.mask == 0 {
            return Ok(Disposition::Denied);
        }
        next(perform)
    }
}

/// The production terminal handler: admits the effect through the durable
/// ledger reservation and the first-hand executor exactly once. The
/// ledger, not the perform, owns dispatch payload custody.
pub struct TerminalDispatch<'a, L: Ledger, E> {
    pub ledger: &'a mut L,
    pub executor: &'a mut E,
    pub permit: &'a L::Permit,
}

impl<L, X> EffectHandler<L::Payload, L::Outcome> for TerminalDispatch<'_, L, X>
where
    L: Ledger,
    X: Executor<L::Payload, L::Outcome>,
{
    type Error = L::Error;

    fn handle(
        &mut self,
        _perform: &Perform<L::Payload>,
        next: &mut dyn FnMut(&Perform<L::Payload>) -> Result<Disposition<L::Outcome>, L::Error>,
    ) -> Result<Disposition<L::Outcome>, L::Error> {
        let _ = next;
        Ok(Disposition::Dispatched(submit(
            self.ledger,
            self.executor,
            self.permit,
        )?))
    }
}

/// A terminal handler that replays a recorded run trace offline. Seeded
/// with the effects a production terminal produced, keyed by the original
/// `EffectId`, it answers without any external side effect; an identity
/// outside the trace is denied — the replay fabricates nothing.
pub struct DeterministicReplayHandler<R, E> {
    trace: BTreeMap<EffectId, Effect<R>>,
    error: PhantomData<E>,
}

impl<R, E> DeterministicReplayHandler<R, E> {
    /// A replay over `(identity, recorded effect)` pairs.
    pub fn new(trace: impl IntoIterator<Item = (EffectId, Effect<R>)>) -> Self {
        Self {
            trace: trace.into_iter().collect(),
            error: PhantomData,
        }
    }

    /// The recorded trace, e.g. to seed a further replay.
    pub fn trace(&self) -> &BTreeMap<EffectId, Effect<R>> {
        &self.trace
    }
}

impl<P, R, E> EffectHandler<P, R> for DeterministicReplayHandler<R, E>
where
    R: Clone,
{
    type Error = E;

    fn handle(
        &mut self,
        perform: &Perform<P>,
        next: &mut dyn FnMut(&Perform<P>) -> Result<Disposition<R>, E>,
    ) -> Result<Disposition<R>, E> {
        let _ = next;
        Ok(match self.trace.get(&perform.id) {
            Some(effect) => Disposition::Dispatched(effect.clone()),
            None => Disposition::Denied,
        })
    }
}

/// The kernel's adjudication of one wake event against a persisted yield.
#[derive(Debug)]
pub enum Resumption<P> {
    /// Authority still holds under the live fence: resume under the
    /// original `EffectId` with the persisted continuation and a permit
    /// minted at the current grant generation.
    Resume {
        permit: P,
        continuation: ContinuationToken,
    },
    /// The event does not satisfy the persisted wake condition yet; the
    /// checkpoint is retained.
    Pending,
    /// The grant or the domain epoch died while yielded: close out without
    /// re-invoking the effect.
    Expired,
    /// No yield checkpoint exists under this identity.
    Unknown,
}

/// Adjudicate a wake event for a yielded effect. The checkpoint is read by
/// its original `EffectId`; resume re-validates the live `domain_epoch`
/// and re-issues a permit at the current grant generation before the
/// continuation is released — a revoked or superseded grant expires
/// without re-invoking the effect. The checkpoint stays until the host
/// releases it via [`Suspension::release`] after the adjudicated outcome
/// is durable.
pub fn resume<A, S>(
    authority: &mut A,
    suspensions: &S,
    cap: &A::Cap,
    id: &EffectId,
    run: &A::Run,
    live: Fence,
    event: &WakeCondition,
) -> Result<Resumption<A::Permit>, S::Error>
where
    A: Authority,
    S: Suspension,
{
    let Some(checkpoint) = suspensions.suspended(id)? else {
        return Ok(Resumption::Unknown);
    };
    if !checkpoint.wake.satisfied_by(event) {
        return Ok(Resumption::Pending);
    }
    if checkpoint.fence.domain_epoch != live.domain_epoch {
        return Ok(Resumption::Expired);
    }
    match authority.issue(cap, run, live) {
        Ok(permit) => Ok(Resumption::Resume {
            permit,
            continuation: checkpoint.continuation,
        }),
        Err(_) => Ok(Resumption::Expired),
    }
}

/// The resource owner's verdict for one queued write, decided at the
/// commit point against the live fence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Adjudicated<R> {
    /// The write reached the executor and its first-hand receipt
    /// returned — committed exactly once.
    Committed(Receipt<R>),
    /// The live fence moved past the queued token before its commit
    /// point: refused, and no external effect ever left custody.
    Denied(EffectId),
    /// The write was admitted to the executor but its outcome cannot be
    /// proven. It is never denied and never repeated.
    InDoubt(EffectId),
}

struct Queued<P> {
    invocation: Invocation<P>,
    fence: Fence,
}

/// The resource owner's serialized adjudication boundary between
/// revocation and external commit. A write is *approved* when it is
/// queued under a minted fence; it is decided only when it reaches the
/// commit point. Revocation (`revoke`) or a new owner (`supersede`)
/// moves the live fence, so a queued token that went stale is refused
/// without ever touching the executor — the loser of the race cannot
/// start a write, and an already admitted but unacknowledged write
/// stays [`Adjudicated::InDoubt`].
pub struct CommitGate<E, P> {
    live: Fence,
    queue: VecDeque<Queued<P>>,
    inner: E,
}

impl<E, P> CommitGate<E, P> {
    /// A gate over the resource owner `inner`, live at `fence`.
    pub fn new(live: Fence, inner: E) -> Self {
        Self {
            live,
            queue: VecDeque::new(),
            inner,
        }
    }

    /// The live fence queued tokens are adjudicated against.
    pub fn live(&self) -> Fence {
        self.live
    }

    /// The wrapped resource owner, e.g. to count its external effects.
    pub fn inner(&self) -> &E {
        &self.inner
    }

    /// Queue an approved write minted under `fence`. Approval is not
    /// commit: the write is adjudicated only when it reaches the commit
    /// point.
    pub fn queue(&mut self, invocation: Invocation<P>, fence: Fence) {
        self.queue.push_back(Queued { invocation, fence });
    }

    /// Writes approved and still awaiting the commit point.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Revoke the current owner: the live fence moves past every
    /// outstanding queued token.
    pub fn revoke(&mut self) {
        self.live.owner_epoch += 1;
    }

    /// Re-seat the live fence after an owner or domain change. Every
    /// token minted under the old fence is stale.
    pub fn supersede(&mut self, live: Fence) {
        self.live = live;
    }

    /// Adjudicate the queue head at the commit point: a stale token is
    /// refused with no external effect; a live token is handed to the
    /// executor once, and an unprovable reply stays in doubt.
    pub fn commit_one<R>(&mut self) -> Option<Adjudicated<R>>
    where
        E: Executor<P, R>,
    {
        let Queued { invocation, fence } = self.queue.pop_front()?;
        if fence.domain_epoch != self.live.domain_epoch
            || fence.owner_epoch != self.live.owner_epoch
        {
            return Some(Adjudicated::Denied(invocation.id));
        }
        Some(match self.inner.execute(&invocation) {
            Some(receipt) if receipt.id == invocation.id => Adjudicated::Committed(receipt),
            _ => Adjudicated::InDoubt(invocation.id),
        })
    }

    /// Adjudicate every queued write in order at the commit point.
    pub fn drain<R>(&mut self) -> Vec<Adjudicated<R>>
    where
        E: Executor<P, R>,
    {
        let mut out = Vec::with_capacity(self.queue.len());
        while let Some(verdict) = self.commit_one() {
            out.push(verdict);
        }
        out
    }
}

/// The outcome of offering one item to a bounded data plane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enqueue {
    /// The item was buffered without loss.
    Queued,
    /// The item was buffered after the oldest `usize` buffered items
    /// were dropped under pressure — reported to the reader as a gap.
    Gapped(usize),
    /// The plane is quarantined after a domain fault; the item was
    /// dropped without stalling the producer.
    Quarantined,
}

/// What a data-plane reader observes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Poll<T> {
    /// The reader next sees the buffered item.
    Item(T),
    /// `usize` buffered items were dropped under pressure before this
    /// poll; the reader resumes at the first surviving item.
    Gap(usize),
    /// Nothing is buffered.
    Empty,
    /// The plane was quarantined after a domain fault.
    Quarantined,
}

/// One domain's bounded data-plane queue for token, log and artifact
/// streams. Overflow drops the oldest buffered items and reports a
/// bounded gap notice — a slow reader never stalls a producer, and the
/// queue can never grow past its bound.
struct DataPlane<T> {
    bound: usize,
    items: VecDeque<T>,
    gap: usize,
    faulted: bool,
}

impl<T> DataPlane<T> {
    fn with_bound(bound: usize) -> Self {
        Self {
            bound: bound.max(1),
            items: VecDeque::new(),
            gap: 0,
            faulted: false,
        }
    }

    fn push(&mut self, item: T) -> Enqueue {
        if self.faulted {
            return Enqueue::Quarantined;
        }
        let mut dropped = 0;
        while self.items.len() >= self.bound {
            self.items.pop_front();
            dropped += 1;
        }
        self.gap += dropped;
        self.items.push_back(item);
        if dropped == 0 {
            Enqueue::Queued
        } else {
            Enqueue::Gapped(dropped)
        }
    }

    fn poll(&mut self) -> Poll<T> {
        if self.faulted {
            return Poll::Quarantined;
        }
        if self.gap > 0 {
            let gap = self.gap;
            self.gap = 0;
            return Poll::Gap(gap);
        }
        self.items
            .pop_front()
            .map(Poll::Item)
            .unwrap_or(Poll::Empty)
    }

    fn fault(&mut self) {
        self.items.clear();
        self.gap = 0;
        self.faulted = true;
    }
}

/// The dual-plane multiplexer over many domains: each domain owns a
/// bounded [`DataPlane`] for bulk streams, and every control message —
/// admit, revoke, cancel, yield — travels one independent FIFO. A slow
/// reader overflows only its own domain's plane, and a faulted plane is
/// quarantined to its own domain; neither can stall another domain's
/// scheduling or the shared control path.
pub struct Planes<D, T, C> {
    bound: usize,
    data: BTreeMap<D, DataPlane<T>>,
    control: VecDeque<(D, C)>,
}

impl<D: Ord, T, C> Planes<D, T, C> {
    /// A multiplexer whose data planes each buffer at most `bound`
    /// items (a bound below one still holds one).
    pub fn new(bound: usize) -> Self {
        Self {
            bound,
            data: BTreeMap::new(),
            control: VecDeque::new(),
        }
    }

    /// Offer `item` on `domain`'s bounded data plane. Overflow reports a
    /// gap instead of stalling; a faulted plane quarantines the item.
    pub fn produce(&mut self, domain: D, item: T) -> Enqueue {
        self.data
            .entry(domain)
            .or_insert_with(|| DataPlane::with_bound(self.bound))
            .push(item)
    }

    /// Read `domain`'s data plane: a bounded gap notice, the next item,
    /// `Empty`, or the quarantine marker.
    pub fn poll(&mut self, domain: &D) -> Poll<T> {
        self.data
            .get_mut(domain)
            .map(DataPlane::poll)
            .unwrap_or(Poll::Empty)
    }

    /// Queue a control message for `domain`. The control path is always
    /// accepted — no data-plane pressure can starve it.
    pub fn send(&mut self, domain: D, message: C) {
        self.control.push_back((domain, message));
    }

    /// The next queued control message in arrival order.
    pub fn next_control(&mut self) -> Option<(D, C)> {
        self.control.pop_front()
    }

    /// Quarantine `domain`'s data plane after a fault: buffered items
    /// are dropped and later reads see the quarantine. Its control path
    /// and every other domain are unaffected.
    pub fn fault(&mut self, domain: &D) {
        if let Some(plane) = self.data.get_mut(domain) {
            plane.fault();
        }
    }
}

/// An opaque capability handle minted by a [`CNode`] table. It locates
/// its slot and pins the grant-root generation observed at mint time;
/// it is never caller-constructible and carries no authority by itself.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CapId {
    slot: u64,
    grant: u64,
    generation: u64,
}

/// A dispatch candidate minted by [`Authority::issue`] on a [`CNode`].
/// Bound to the run, the minting slot's grant tree, the grant generation
/// at issue and the caller's fencing token; revalidation before commit
/// is a generation compare plus a delegation-chain walk, never a
/// re-grant.
#[derive(Clone, Copy, Debug)]
pub struct CapPermit<R> {
    slot: u64,
    grant: u64,
    generation: u64,
    run: R,
    fence: Fence,
}

impl<R> CapPermit<R> {
    /// The run this dispatch candidate is bound to.
    pub fn run(&self) -> &R {
        &self.run
    }

    /// The fencing token captured at issue.
    pub fn fence(&self) -> Fence {
        self.fence
    }
}

/// Why a [`CNode`] operation was refused. Unit variants only; a refusal
/// reveals nothing about the table beyond the failed call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CNodeError {
    /// The handle is dead, revoked, superseded by a newer grant
    /// generation, or foreign to this table.
    Stale,
    /// The derived mask exceeds the parent handle's rights.
    Widening,
}

impl std::fmt::Display for CNodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CNodeError::Stale => "capability is dead, revoked or stale",
            CNodeError::Widening => "derived rights exceed the parent grant",
        })
    }
}

impl std::error::Error for CNodeError {}

struct CSlot {
    parent: Option<u64>,
    /// The grant root slot of this derivation tree.
    grant: u64,
    /// The revocation epoch; bumped only on the grant root itself.
    generation: u64,
    rights: Rights,
    dead: bool,
}

/// The broker-owned Capability Node table: one authoritative map of
/// delegation slots. Attenuation only removes rights (`derive` refuses a
/// wider mask), and revocation is O(1): revoking a grant root bumps its
/// generation so every handle of that tree fails the generation compare
/// at the same serialization point, while revoking a mid-tree handle
/// tombstones its slot so the delegation-chain walk refuses it and every
/// handle derived beneath it. Validity is adjudicated only here — a
/// handle presented to any other boundary is an opaque token. `R` is the
/// run locator type of the embedding ledger; it only appears inside
/// minted permits.
pub struct CNode<R = ()> {
    slots: BTreeMap<u64, CSlot>,
    next: u64,
    run: PhantomData<R>,
}

impl<R> Default for CNode<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R> CNode<R> {
    /// An empty table.
    pub fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
            next: 0,
            run: PhantomData,
        }
    }

    /// Mint a fresh grant root holding `rights`. A grant is the
    /// revocation unit of its whole derivation tree.
    pub fn mint(&mut self, rights: Rights) -> CapId {
        let slot = self.fresh_slot();
        self.slots.insert(
            slot,
            CSlot {
                parent: None,
                grant: slot,
                generation: 0,
                rights,
                dead: false,
            },
        );
        CapId {
            slot,
            grant: slot,
            generation: 0,
        }
    }

    /// Whether `cap` resolves to a live handle: its slot exists, its
    /// grant generation is current, and no slot on its delegation chain
    /// — including its own — was tombstoned by a mid-tree revoke.
    pub fn live(&self, cap: &CapId) -> bool {
        let mut cursor = Some(cap.slot);
        while let Some(id) = cursor {
            match self.slots.get(&id) {
                Some(slot) if !slot.dead => cursor = slot.parent,
                _ => return false,
            }
        }
        match self.slots.get(&cap.grant) {
            Some(grant) => grant.generation == cap.generation,
            None => false,
        }
    }

    /// Whether an issued permit may still reach the commit point: the
    /// grant generation minted on it is current and no ancestor of its
    /// slot was tombstoned after issue. A stale permit is refused —
    /// never re-granted.
    pub fn revalidate(&self, permit: &CapPermit<R>) -> bool {
        self.live(&CapId {
            slot: permit.slot,
            grant: permit.grant,
            generation: permit.generation,
        })
    }

    fn fresh_slot(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// Resolve a handle to its live slot, refusing dead, revoked and
    /// stale handles uniformly.
    fn slot(&self, cap: &CapId) -> Result<&CSlot, CNodeError> {
        if !self.live(cap) {
            return Err(CNodeError::Stale);
        }
        self.slots.get(&cap.slot).ok_or(CNodeError::Stale)
    }
}

impl<R: Clone> Authority for CNode<R> {
    type Cap = CapId;
    type Permit = CapPermit<R>;
    type Run = R;
    type Error = CNodeError;

    /// Mint a strictly narrower handle under `parent`; the mask must be
    /// covered by the parent's live rights.
    fn derive(&mut self, parent: &CapId, rights: Rights) -> Result<CapId, CNodeError> {
        let row = self.slot(parent)?;
        if !row.rights.covers(rights) {
            return Err(CNodeError::Widening);
        }
        let (grant, minted) = (row.grant, row.generation);
        let slot = self.fresh_slot();
        let generation = self
            .slots
            .get(&grant)
            .map(|root| root.generation)
            .unwrap_or(minted);
        self.slots.insert(
            slot,
            CSlot {
                parent: Some(parent.slot),
                grant,
                generation,
                rights,
                dead: false,
            },
        );
        Ok(CapId {
            slot,
            grant,
            generation,
        })
    }

    /// Invalidate `cap` and every handle derived from it in O(1). On the
    /// grant root the generation bumps once so the entire tree goes
    /// stale at one compare; on a mid-tree handle the slot is
    /// tombstoned so the chain walk refuses it and its descendants —
    /// siblings keep their authority.
    fn revoke(&mut self, cap: &CapId) -> Result<(), CNodeError> {
        if !self.slots.contains_key(&cap.slot) {
            return Err(CNodeError::Stale);
        }
        if cap.slot == cap.grant {
            let grant = self.slots.get_mut(&cap.grant).ok_or(CNodeError::Stale)?;
            grant.generation = grant.generation.checked_add(1).ok_or(CNodeError::Stale)?;
            grant.dead = true;
        } else {
            self.slots.get_mut(&cap.slot).ok_or(CNodeError::Stale)?.dead = true;
        }
        Ok(())
    }

    /// Mint the dispatch candidate for `run` under the live grant
    /// generation. A dead, revoked or superseded handle is refused,
    /// never queued.
    fn issue(&mut self, cap: &CapId, run: &R, fence: Fence) -> Result<CapPermit<R>, CNodeError> {
        let row = self.slot(cap)?;
        Ok(CapPermit {
            slot: cap.slot,
            grant: row.grant,
            generation: self
                .slots
                .get(&row.grant)
                .map(|grant| grant.generation)
                .unwrap_or(row.generation),
            run: run.clone(),
            fence,
        })
    }
}

pub use memory::{
    HostMemoryBudget, HostMemoryPool, HostMemorySample, MemoryAllocation, MemoryBalancer,
    MemoryControlAction, MemoryControlDecision, MemoryControlReason, MemoryGovernanceError,
    MemoryHysteresis, MemoryPressure, MemoryPressureYielded, MemoryResume, MemoryThrottle,
    MemoryUsage, MemoryWorkload, OS_MEMORY_RESERVE_FLOOR_BYTES, ReclaimPolicy,
    ResourceBudgetExceeded, os_memory_reserve_bytes,
};
