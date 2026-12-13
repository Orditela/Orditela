//! `orditela-shell`: the Electron-style App Shell over the Orditela
//! kernel — the preload bridge that admits a declarative
//! [`CapManifest`], assembles the composable host `EffectHandler` stack
//! it permits (trace & redaction → Steer → ceiling → embedder
//! middleware → terminal), mints W3C trace contexts, records OTel-shaped
//! span records onto the dual-plane channels, and serves the ADP
//! inspection socket and the runtime-bundle packaging surface.
#![forbid(unsafe_code)]

mod adp;
mod bundle;
pub mod cap;
pub mod memory;
mod steer;
mod trace;

#[cfg(any(unix, windows))]
pub use adp::AdpServer;
pub use bundle::{Bundle, Leak, Verdict};
pub use cap::{CapManifest, MANIFEST_VERSION, ManifestError, SandboxFloor};
pub use memory::{
    MemoryGovernor, MemoryGovernorHandle, MemoryRuntimeError, ProcessMemoryContract,
    WorkloadOutput, WorkloadOutputForwarder,
};
pub use steer::{Decision, Steer, SteerHandler};
pub use trace::{Ids, Outcome, Redactor, SpanContext, SpanId, SpanLog, SpanRecord, TraceId};

use std::collections::BTreeMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use orditela_core::{
    CeilingHandler, Disposition, Effect, EffectHandler, EffectId, EffectKind, Fence, FrameTree,
    Next, Perform, Planes, Suspension, YieldCheckpoint,
};

/// The trait-object spelling used across stack assembly — payloads
/// cross the ABI/embedder boundary as bytes only.
pub type DynHandler<'a, E> = &'a mut dyn EffectHandler<Vec<u8>, Vec<u8>, Error = E>;

/// A control-plane message: the lifecycle of one effect, never its
/// bulk payload. Control messages travel the independent FIFO that
/// data-plane pressure can never starve.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Control {
    /// An effect entered the dispatch stack.
    Performed(EffectId),
    /// An effect left the stack with a terminal meaning.
    Resolved(EffectId),
}

/// The state every ADP client and every handler shares: the manifest,
/// the execution tree, the span log with its watchers, the dual-plane
/// channels and the steering point.
pub struct Shared {
    /// The admitted capability contract.
    pub manifest: CapManifest,
    /// Trace/span id mint.
    pub ids: Ids,
    /// The session's execution tree.
    pub tree: Mutex<FrameTree>,
    /// The recorded causal trace.
    pub spans: Mutex<SpanLog>,
    /// Live ADP watchers.
    pub watchers: Mutex<Vec<Sender<SpanRecord>>>,
    /// Dual-plane channels: bounded data plane for span records,
    /// independent control FIFO for effect lifecycle.
    pub planes: Mutex<Planes<String, SpanRecord, Control>>,
    /// The interactive steering point.
    pub steer: Arc<Steer>,
    /// The diagnostic-boundary scrubber.
    pub redactor: Redactor,
}

/// One effect to perform: the run/attempt coordinates, the boundary
/// kind and the payload bytes.
pub struct Request {
    /// The run this effect belongs to.
    pub run: i64,
    /// The attempt within the run (drives the perform fence).
    pub attempt: i64,
    /// The boundary-crossing kind, checked against the manifest ceiling.
    pub kind: EffectKind,
    /// The payload bytes the mounted stack sees.
    pub payload: Vec<u8>,
}

/// A running application session over one admitted manifest.
pub struct Session {
    shared: Arc<Shared>,
    run_spans: BTreeMap<i64, SpanContext>,
    ordinals: BTreeMap<(i64, i64), i64>,
}

impl Session {
    /// Admit `manifest`: build the session state its capabilities
    /// permit. Nothing outside the manifest exists.
    pub fn admit(manifest: CapManifest, capacity: usize) -> Self {
        let shared = Shared {
            manifest,
            ids: Ids::default(),
            tree: Mutex::new(FrameTree::with_capacity(capacity.max(1))),
            spans: Mutex::new(SpanLog::default()),
            watchers: Mutex::new(Vec::new()),
            planes: Mutex::new(Planes::new(64)),
            steer: Arc::new(Steer::default()),
            redactor: Redactor::from_env(),
        };
        Session {
            shared: Arc::new(shared),
            run_spans: BTreeMap::new(),
            ordinals: BTreeMap::new(),
        }
    }

    /// The shared state the ADP server observes.
    pub fn shared(&self) -> Arc<Shared> {
        self.shared.clone()
    }

    /// The admitted manifest.
    pub fn manifest(&self) -> &CapManifest {
        &self.shared.manifest
    }

    /// Operate on the execution tree under the session lock.
    pub fn with_tree<T>(&self, f: impl FnOnce(&mut FrameTree) -> T) -> T {
        f(&mut self.shared.tree.lock().unwrap())
    }

    /// Perform `request` through the manifest's permitted handler
    /// stack: trace & redaction, Steer (armed only under ADP), the
    /// manifest ceiling, the embedder's middleware in declaration
    /// order, then the terminal handler — with a Yield decision
    /// committed to `suspensions` before the worker slot is released.
    /// The span record opens on the data plane when the dispatch enters
    /// and closes with its adjudicated outcome; the control FIFO
    /// carries the lifecycle markers.
    pub fn perform<E, S>(
        &mut self,
        request: &Request,
        middleware: &mut [DynHandler<'_, E>],
        terminal: DynHandler<'_, E>,
        suspensions: &mut S,
    ) -> Result<Disposition<Vec<u8>>, E>
    where
        S: Suspension<Error = E>,
    {
        let ordinal = self
            .ordinals
            .entry((request.run, request.attempt))
            .or_insert(0);
        *ordinal += 1;
        let perform = Perform {
            id: EffectId {
                domain: self.shared.manifest.name.clone(),
                run: request.run,
                attempt: request.attempt,
                ordinal: *ordinal,
            },
            kind: request.kind,
            fence: Fence {
                domain_epoch: 1,
                owner_epoch: 1,
                attempt: request.attempt,
            },
            payload: request.payload.clone(),
        };
        self.perform_pinned(&perform, middleware, terminal, suspensions)
    }

    /// Drive a host-ledger identity through the same stack, including after restart.
    /// The ledger must check the capability and fence again at reservation.
    pub fn perform_pinned<E, S>(
        &mut self,
        perform: &Perform<Vec<u8>>,
        middleware: &mut [DynHandler<'_, E>],
        terminal: DynHandler<'_, E>,
        suspensions: &mut S,
    ) -> Result<Disposition<Vec<u8>>, E>
    where
        S: Suspension<Error = E>,
    {
        if perform.id.domain != self.shared.manifest.name
            || perform.id.attempt != perform.fence.attempt
        {
            return Ok(Disposition::Denied);
        }
        let run = perform.id.run;
        let shared = self.shared.clone();
        let parent = match self.run_spans.get(&run) {
            Some(context) => *context,
            None => {
                let context = shared.ids.root();
                self.run_spans.insert(run, context);
                let span = SpanRecord {
                    seq: 0,
                    context,
                    parent: None,
                    name: "run-root".to_owned(),
                    effect: None,
                    attributes: BTreeMap::new(),
                    outcome: Outcome::Open,
                };
                record_span(&shared, span);
                context
            }
        };
        let context = shared.ids.child(&parent);
        let effect = perform.id.clone();
        shared.planes.lock().unwrap().send(
            shared.manifest.name.clone(),
            Control::Performed(effect.clone()),
        );
        let mut trace_h = TraceHandler::<E>::new(context, parent.span, shared.clone());
        let mut steer_h = SteerHandler::<E>::new(shared.steer.clone());
        let mut ceiling = CeilingHandler::<E>::new(shared.manifest.ceiling);
        let mut stack: Vec<DynHandler<'_, E>> = vec![&mut trace_h, &mut steer_h, &mut ceiling];
        stack.extend(
            middleware
                .iter_mut()
                .map(|handler| &mut **handler as DynHandler<'_, E>),
        );
        stack.push(terminal);
        let outcome = orditela_core::perform(&mut stack, suspensions, perform)?;
        shared
            .planes
            .lock()
            .unwrap()
            .send(shared.manifest.name.clone(), Control::Resolved(effect));
        Ok(outcome)
    }
}

/// The span-boundary middleware: opens the span record under the
/// perform's minted W3C context, passes the call down the stack, then
/// closes the record with the adjudicated outcome and the settled
/// receipt payload — redacted before it crosses the diagnostic
/// boundary.
pub struct TraceHandler<E> {
    context: SpanContext,
    parent: SpanId,
    shared: Arc<Shared>,
    error: std::marker::PhantomData<E>,
}

impl<E> TraceHandler<E> {
    /// A handler that will record `perform`'s span under `context`.
    pub fn new(context: SpanContext, parent: SpanId, shared: Arc<Shared>) -> Self {
        Self {
            context,
            parent,
            shared,
            error: std::marker::PhantomData,
        }
    }
}

fn kind_name(kind: EffectKind) -> &'static str {
    match kind {
        EffectKind::CallModel => "call-model",
        EffectKind::CallTool => "call-tool",
        EffectKind::ReadWorkspace => "read-workspace",
        EffectKind::WriteArtifact => "write-artifact",
        EffectKind::RequestApproval => "request-approval",
        EffectKind::SpawnFrame => "spawn-frame",
        EffectKind::EmitMetric => "emit-metric",
    }
}

fn record_span(shared: &Shared, span: SpanRecord) -> u64 {
    let seq = shared.spans.lock().unwrap().record(span.clone());
    let mut span = span;
    span.seq = seq;
    shared
        .planes
        .lock()
        .unwrap()
        .produce(shared.manifest.name.clone(), span.clone());
    shared
        .watchers
        .lock()
        .unwrap()
        .retain(|sink| sink.send(span.clone()).is_ok());
    seq
}

fn broadcast_close(shared: &Shared, span: SpanRecord) {
    shared
        .planes
        .lock()
        .unwrap()
        .produce(shared.manifest.name.clone(), span.clone());
    shared
        .watchers
        .lock()
        .unwrap()
        .retain(|sink| sink.send(span.clone()).is_ok());
}

impl<E> EffectHandler<Vec<u8>, Vec<u8>> for TraceHandler<E> {
    type Error = E;

    fn handle(
        &mut self,
        perform: &Perform<Vec<u8>>,
        next: Next<'_, Vec<u8>, Vec<u8>, Self::Error>,
    ) -> Result<Disposition<Vec<u8>>, Self::Error> {
        let mut attributes = BTreeMap::new();
        attributes.insert("effect.kind".to_owned(), kind_name(perform.kind).to_owned());
        attributes.insert(
            "effect.id".to_owned(),
            format!(
                "{}.{}.{}.{}",
                perform.id.domain, perform.id.run, perform.id.attempt, perform.id.ordinal
            ),
        );
        attributes.insert("effect.bytes".to_owned(), perform.payload.len().to_string());
        let span = SpanRecord {
            seq: 0,
            context: self.context,
            parent: Some(self.parent),
            name: kind_name(perform.kind).to_owned(),
            effect: Some(perform.id.clone()),
            attributes,
            outcome: Outcome::Open,
        };
        let seq = record_span(&self.shared, span);
        let outcome = next(perform);
        let (verdict, settled) = match &outcome {
            Ok(Disposition::Dispatched(Effect::Settled(receipt))) => {
                (Outcome::Dispatched, Some(receipt.outcome.clone()))
            }
            Ok(Disposition::Dispatched(Effect::InDoubt(_))) => (Outcome::InDoubt, None),
            Ok(Disposition::Yielded(_, _, _)) => (Outcome::Yielded, None),
            _ => (Outcome::Denied, None),
        };
        let mut closed = SpanRecord {
            seq,
            context: self.context,
            parent: Some(self.parent),
            name: kind_name(perform.kind).to_owned(),
            effect: Some(perform.id.clone()),
            attributes: BTreeMap::new(),
            outcome: verdict,
        };
        closed
            .attributes
            .insert("effect.kind".to_owned(), kind_name(perform.kind).to_owned());
        closed.attributes.insert(
            "effect.id".to_owned(),
            format!(
                "{}.{}.{}.{}",
                perform.id.domain, perform.id.run, perform.id.attempt, perform.id.ordinal
            ),
        );
        closed
            .attributes
            .insert("effect.bytes".to_owned(), perform.payload.len().to_string());
        if let Some(payload) = settled {
            closed
                .attributes
                .insert("outcome".to_owned(), cap::hex_encode(&payload));
        }
        self.shared.spans.lock().unwrap().close(seq, &closed);
        broadcast_close(&self.shared, closed);
        outcome
    }
}

/// An in-memory [`Suspension`] port for embedders without their own
/// WAL: checkpoints by original `EffectId`, `Error = E` so it composes
/// with any handler stack. Durable hosts inject their own
/// implementation.
pub struct MemSuspension<E> {
    checkpoints: BTreeMap<EffectId, YieldCheckpoint>,
    error: std::marker::PhantomData<E>,
}

impl<E> Default for MemSuspension<E> {
    fn default() -> Self {
        Self {
            checkpoints: BTreeMap::new(),
            error: std::marker::PhantomData,
        }
    }
}

impl<E> Suspension for MemSuspension<E> {
    type Error = E;

    fn suspend(&mut self, checkpoint: &YieldCheckpoint) -> Result<(), E> {
        self.checkpoints
            .insert(checkpoint.id.clone(), checkpoint.clone());
        Ok(())
    }

    fn suspended(&self, id: &EffectId) -> Result<Option<YieldCheckpoint>, E> {
        Ok(self.checkpoints.get(id).cloned())
    }

    fn release(&mut self, id: &EffectId) -> Result<(), E> {
        self.checkpoints.remove(id);
        Ok(())
    }
}
