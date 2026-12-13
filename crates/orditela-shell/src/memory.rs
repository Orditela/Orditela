//! Runtime memory-governance control plane for managed subordinate process
//! trees. The governor owns no workload stdout/stderr stream: measurements
//! and commands use the sandbox sideband control surface, so bulk output can
//! never starve memory control.

use std::collections::BTreeMap;
use std::process::{ChildStderr, ChildStdout, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use orditela_core::{
    FrameId, HostMemoryBudget, HostMemorySample, MemoryBalancer, MemoryControlAction,
    MemoryHysteresis, MemoryPressure, MemoryUsage, MemoryWorkload, ReclaimPolicy,
};
use orditela_sandbox::{
    Adapter, Confined, Domain, HostMemoryPressure, HostMemoryProbe, Isolation,
    MemoryTreePressureAction, Refusal, ResourceLimits, ResourceUpdateError, TreeMemoryMeasurement,
};

use crate::{Outcome, Shared, SpanRecord};

/// Static declarative governance for one subordinate workload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessMemoryContract {
    /// Weighted fair-share priority. Higher values are less preferred victims.
    pub priority_weight: u64,
    /// Guaranteed weighted allocation floor.
    pub min_floor_bytes: u64,
    /// Declared soft memory cap before dynamic redistribution.
    pub soft_cap_bytes: u64,
    /// Declared hard memory cap before dynamic redistribution.
    pub hard_cap_bytes: u64,
    /// Reclamation order once escalation reaches suspension/eviction.
    pub reclaim_policy: ReclaimPolicy,
}

impl ProcessMemoryContract {
    fn core(self, frame: FrameId) -> MemoryWorkload {
        MemoryWorkload {
            frame,
            priority_weight: self.priority_weight,
            min_floor_bytes: self.min_floor_bytes,
            soft_cap_bytes: self.soft_cap_bytes,
            hard_cap_bytes: self.hard_cap_bytes,
            reclaim_policy: self.reclaim_policy,
        }
    }

    fn initial_limits(self) -> ResourceLimits {
        ResourceLimits {
            memory_soft_cap_bytes: Some(self.soft_cap_bytes),
            memory_hard_cap_bytes: Some(self.hard_cap_bytes),
            ..ResourceLimits::NONE
        }
    }
}

/// The workload output streams owned by the caller, not by the memory control
/// plane. The governor takes these pipes out of the confined child before it
/// stores the process handle, so consuming or forwarding them is independent
/// of every memory measurement and control-cycle decision.
pub struct WorkloadOutput {
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

/// Joinable forwarding tasks created from [`WorkloadOutput`].
pub struct WorkloadOutputForwarder {
    threads: Vec<JoinHandle<std::io::Result<()>>>,
}

impl WorkloadOutputForwarder {
    /// Wait until the workload closes both streams. Copying errors are
    /// returned after every forwarding task has had the opportunity to drain.
    pub fn wait(self) -> std::io::Result<()> {
        let mut first_error = None;
        for thread in self.threads {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error.get_or_insert(std::io::Error::other("output forwarder panicked"));
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl WorkloadOutput {
    /// Forward stdout and stderr independently to this process's matching
    /// streams. Each direction has its own thread, so a verbose writer cannot
    /// block memory sampling and one stream cannot starve the other.
    pub fn forward(self) -> WorkloadOutputForwarder {
        self.forward_to(true)
    }

    /// Drain both streams independently without retaining them in the memory
    /// governor. This is explicit caller policy, not silent loss.
    pub fn drain(self) -> WorkloadOutputForwarder {
        self.forward_to(false)
    }

    fn forward_to(self, visible: bool) -> WorkloadOutputForwarder {
        let mut threads = Vec::new();
        if let Some(mut pipe) = self.stdout {
            threads.push(std::thread::spawn(move || {
                if visible {
                    std::io::copy(&mut pipe, &mut std::io::stdout()).map(|_| ())
                } else {
                    std::io::copy(&mut pipe, &mut std::io::sink()).map(|_| ())
                }
            }));
        }
        if let Some(mut pipe) = self.stderr {
            threads.push(std::thread::spawn(move || {
                if visible {
                    std::io::copy(&mut pipe, &mut std::io::stderr()).map(|_| ())
                } else {
                    std::io::copy(&mut pipe, &mut std::io::sink()).map(|_| ())
                }
            }));
        }
        WorkloadOutputForwarder { threads }
    }
}

/// Why memory control could not be performed.
#[derive(Debug)]
pub enum MemoryRuntimeError {
    /// Placement was refused before the child started.
    Placement(Refusal),
    /// Runtime platform control failed.
    Control(ResourceUpdateError),
    /// Host memory measurement is unavailable.
    HostMemory,
    /// The balancer refused the declarative workload contract.
    Contract(String),
    /// The host pool cannot grant even one byte to a new workload.
    ZeroHostBudget,
    /// Reaping observed process exit but platform leaf finalization failed.
    Finalization(std::io::Error),
}

impl std::fmt::Display for MemoryRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Placement(error) => write!(f, "memory workload placement refused: {error}"),
            Self::Control(error) => write!(f, "memory control failed: {error:?}"),
            Self::HostMemory => f.write_str("host memory status is unavailable"),
            Self::Contract(error) => f.write_str(error),
            Self::ZeroHostBudget => f.write_str("host memory pool has no allocatable bytes"),
            Self::Finalization(error) => write!(f, "memory control finalization failed: {error}"),
        }
    }
}

impl std::error::Error for MemoryRuntimeError {}

/// A control cycle that failed after applying part of its deterministic
/// action batch. The successful actions remain available to callers because
/// resource-governance receipts must not be hidden by an unrelated later
/// control error.
#[derive(Debug)]
pub struct MemoryControlCycleError {
    error: MemoryRuntimeError,
    completed_actions: Vec<MemoryControlAction>,
}

impl MemoryControlCycleError {
    fn new(error: MemoryRuntimeError, completed_actions: Vec<MemoryControlAction>) -> Self {
        Self {
            error,
            completed_actions,
        }
    }

    /// The first control error encountered by the cycle.
    pub fn error(&self) -> &MemoryRuntimeError {
        &self.error
    }

    /// Actions the platform accepted before or after that error.
    pub fn completed_actions(&self) -> &[MemoryControlAction] {
        &self.completed_actions
    }

    /// Split the failure into its cause and successful action batch.
    pub fn into_parts(self) -> (MemoryRuntimeError, Vec<MemoryControlAction>) {
        (self.error, self.completed_actions)
    }
}

impl std::fmt::Display for MemoryControlCycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for MemoryControlCycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn core_host_sample(
    host: orditela_sandbox::HostMemoryStatus,
    host_headroom_bytes: u64,
) -> HostMemorySample {
    HostMemorySample {
        physical_total_bytes: host.physical_total_bytes,
        swap_used_bytes: host.swap_used_bytes.saturating_add(host_headroom_bytes),
        pressure: match host.pressure {
            HostMemoryPressure::Normal => MemoryPressure::Normal,
            HostMemoryPressure::Elevated => MemoryPressure::Elevated,
            HostMemoryPressure::Critical => MemoryPressure::Critical,
        },
    }
}

struct ManagedProcess {
    confined: Confined,
    last: Option<(Instant, u64)>,
    terminal_reported: bool,
}

/// The shell runtime memory governor. It adapts host memory pressure and
/// process-tree measurements into the deterministic core balancer, then
/// applies the returned cap and pressure actions through platform controls.
pub struct MemoryGovernor<A> {
    adapter: A,
    balancer: MemoryBalancer,
    shared: Arc<Shared>,
    processes: BTreeMap<FrameId, ManagedProcess>,
    interval: Duration,
    host_headroom_bytes: u64,
}

impl<A> MemoryGovernor<A>
where
    A: Adapter + HostMemoryProbe,
{
    /// Create a governor reporting observability spans into `shared`.
    pub fn new(adapter: A, shared: Arc<Shared>, interval: Duration) -> Self {
        Self::with_hysteresis(adapter, shared, interval, MemoryHysteresis::default())
    }

    /// Create a governor with deterministic test/tuning hysteresis.
    pub fn with_hysteresis(
        adapter: A,
        shared: Arc<Shared>,
        interval: Duration,
        hysteresis: MemoryHysteresis,
    ) -> Self {
        let balancer =
            MemoryBalancer::with_hysteresis(hysteresis).unwrap_or_else(|_| MemoryBalancer::new());
        Self {
            adapter,
            balancer,
            shared,
            processes: BTreeMap::new(),
            interval: interval.max(Duration::from_millis(10)),
            host_headroom_bytes: 0,
        }
    }

    /// Reserve additional host memory outside this governor's pool. The
    /// headroom is part of the declarative orchestration contract and makes
    /// deterministic small-pool integration tests possible on large hosts.
    pub fn set_host_headroom_bytes(&mut self, headroom: u64) {
        self.host_headroom_bytes = headroom;
    }

    /// Admit and start one confined process tree under dynamic governance.
    pub fn admit_process(
        &mut self,
        frame: FrameId,
        contract: ProcessMemoryContract,
        command: &Command,
    ) -> Result<WorkloadOutput, MemoryRuntimeError> {
        let host = self
            .adapter
            .host_memory_status()
            .map_err(|_| MemoryRuntimeError::HostMemory)?;
        let initial_pool =
            HostMemoryBudget::new().observe(core_host_sample(host, self.host_headroom_bytes));
        if initial_pool.allocatable_bytes == 0 {
            return Err(MemoryRuntimeError::ZeroHostBudget);
        }
        let isolation = Isolation {
            resources: contract.initial_limits(),
            ..Isolation::default()
        };
        self.balancer
            .admit(contract.core(frame))
            .map_err(|error| MemoryRuntimeError::Contract(error.to_string()))?;
        match orditela_sandbox::place(&self.adapter, isolation, &Domain::read_only(), command) {
            Ok(mut confined) => {
                let output = WorkloadOutput {
                    stdout: confined.take_stdout(),
                    stderr: confined.take_stderr(),
                };
                self.processes.insert(
                    frame,
                    ManagedProcess {
                        confined,
                        last: None,
                        terminal_reported: false,
                    },
                );
                Ok(output)
            }
            Err(error) => {
                self.balancer.remove(frame);
                Err(MemoryRuntimeError::Placement(error))
            }
        }
    }

    /// Run one deterministic low-frequency control cycle. Measurements are
    /// read only from the platform sideband; no workload output is consumed.
    pub fn control_cycle(&mut self) -> Result<Vec<MemoryControlAction>, MemoryControlCycleError> {
        let host = self.adapter.host_memory_status().map_err(|_| {
            MemoryControlCycleError::new(MemoryRuntimeError::HostMemory, Vec::new())
        })?;
        let sample = core_host_sample(host, self.host_headroom_bytes);
        let mut usage = Vec::new();
        let mut terminal = Vec::new();
        let mut finalization_error = None;
        for (frame, process) in &mut self.processes {
            match process.confined.memory_measurement() {
                Ok(measured) => {
                    let now = Instant::now();
                    let growth = growth_rate(process.last, now, measured.resident_bytes);
                    process.last = Some((now, measured.resident_bytes));
                    usage.push(MemoryUsage {
                        frame: *frame,
                        resident_bytes: measured.resident_bytes,
                        growth_bytes_per_second: growth,
                    });
                    if measured.exceeded.is_some() && !process.terminal_reported {
                        process.terminal_reported = true;
                        terminal.push((*frame, measured));
                    }
                }
                Err(_) => match process.confined.try_wait() {
                    Ok(Some(_)) => {
                        self.balancer.remove(*frame);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        finalization_error.get_or_insert(MemoryRuntimeError::Finalization(error));
                    }
                },
            }
        }
        for (frame, measured) in terminal {
            self.emit_terminal_measurement(frame, measured);
            self.balancer.remove(frame);
        }
        let decision = self.balancer.observe(sample, &usage);
        let mut emitted = Vec::new();
        let mut first_error = finalization_error;
        for action in decision.actions {
            let mut action_applied = true;
            match action {
                MemoryControlAction::RebalanceCap(allocation) => {
                    let applied = if let Some(process) = self.processes.get_mut(&allocation.frame) {
                        process.confined.update_resource_limits(ResourceLimits {
                            memory_soft_cap_bytes: Some(allocation.effective_soft_cap_bytes),
                            memory_hard_cap_bytes: Some(allocation.effective_hard_cap_bytes),
                            ..ResourceLimits::NONE
                        })
                    } else {
                        Ok(())
                    };
                    match applied {
                        Ok(()) => {
                            self.balancer.note_cap_applied(allocation);
                            self.emit_budget(
                                allocation.frame,
                                allocation.effective_soft_cap_bytes,
                                allocation.effective_hard_cap_bytes,
                            );
                        }
                        Err(error) => {
                            first_error.get_or_insert(MemoryRuntimeError::Control(error));
                            action_applied = false;
                        }
                    }
                }
                MemoryControlAction::Throttle(receipt) => {
                    self.emit_pressure(
                        "throttle",
                        receipt.frame,
                        receipt.resident_bytes,
                        receipt.effective_soft_cap_bytes,
                        receipt.effective_hard_cap_bytes,
                        &format!("{:?}", receipt.reason),
                    );
                }
                MemoryControlAction::YieldForMemory(receipt) => {
                    if let Some(process) = self.processes.get(&receipt.frame) {
                        match process
                            .confined
                            .apply_memory_pressure_action(MemoryTreePressureAction::YieldForMemory)
                        {
                            Ok(()) => self.emit_pressure(
                                "yield",
                                receipt.frame,
                                receipt.resident_bytes,
                                receipt.effective_soft_cap_bytes,
                                receipt.effective_hard_cap_bytes,
                                &format!("{:?}", receipt.reason),
                            ),
                            Err(error) => {
                                first_error.get_or_insert(MemoryRuntimeError::Control(error));
                                action_applied = false;
                            }
                        }
                    } else {
                        action_applied = false;
                    }
                }
                MemoryControlAction::Resume(receipt) => {
                    if let Some(process) = self.processes.get(&receipt.frame) {
                        match process
                            .confined
                            .apply_memory_pressure_action(MemoryTreePressureAction::Resume)
                        {
                            Ok(()) => {
                                self.balancer.note_resume_applied(receipt.frame);
                                self.emit_pressure(
                                    "resume",
                                    receipt.frame,
                                    receipt.resident_bytes,
                                    receipt.effective_soft_cap_bytes,
                                    receipt.effective_hard_cap_bytes,
                                    "pressure_cleared",
                                );
                            }
                            Err(error) => {
                                first_error.get_or_insert(MemoryRuntimeError::Control(error));
                                action_applied = false;
                            }
                        }
                    } else {
                        action_applied = false;
                    }
                }
                MemoryControlAction::EvictTree(receipt) => {
                    if let Some(process) = self.processes.get(&receipt.frame) {
                        match process
                            .confined
                            .apply_memory_pressure_action(MemoryTreePressureAction::EvictTree)
                        {
                            Ok(()) => {
                                self.emit_pressure(
                                    "evict",
                                    receipt.frame,
                                    receipt.resident_bytes,
                                    receipt.effective_soft_cap_bytes,
                                    receipt.effective_hard_cap_bytes,
                                    &format!("{:?}", receipt.reason),
                                );
                                self.emit_exceeded(
                                    receipt.frame,
                                    receipt.resident_bytes,
                                    receipt.effective_soft_cap_bytes,
                                    receipt.effective_hard_cap_bytes,
                                    "evict_tree",
                                );
                                self.balancer.remove(receipt.frame);
                            }
                            Err(error) => {
                                first_error.get_or_insert(MemoryRuntimeError::Control(error));
                                action_applied = false;
                            }
                        }
                    } else {
                        action_applied = false;
                    }
                }
            }
            if action_applied {
                emitted.push(action);
            }
        }
        match first_error {
            Some(error) => Err(MemoryControlCycleError::new(error, emitted)),
            None => Ok(emitted),
        }
    }

    /// Read the current sideband memory measurement for one managed tree.
    pub fn memory_measurement(
        &mut self,
        frame: FrameId,
    ) -> Result<TreeMemoryMeasurement, MemoryRuntimeError> {
        self.processes
            .get_mut(&frame)
            .ok_or(MemoryRuntimeError::Control(
                ResourceUpdateError::Unsupported,
            ))?
            .confined
            .memory_measurement()
            .map_err(MemoryRuntimeError::Control)
    }

    /// Terminate surviving members of one managed tree through its platform
    /// resource-control surface. Terminal platform evidence can arrive after
    /// only one member was killed; this is the explicit tree cleanup step that
    /// must precede waiting for the root.
    pub fn terminate_process_tree(&mut self, frame: FrameId) -> Result<(), MemoryRuntimeError> {
        self.processes
            .get(&frame)
            .ok_or(MemoryRuntimeError::Control(
                ResourceUpdateError::Unsupported,
            ))?
            .confined
            .apply_memory_pressure_action(MemoryTreePressureAction::EvictTree)
            .map_err(MemoryRuntimeError::Control)
    }

    /// Remove one fully reaped tree from governance. Callers use this after
    /// consuming any terminal evidence they need; long-lived shared governors
    /// must not accumulate completed frames.
    pub fn retire_process(&mut self, frame: FrameId) -> bool {
        self.balancer.remove(frame);
        self.processes.remove(&frame).is_some()
    }

    /// Reap one managed process tree after it has exited and return its status.
    pub fn wait_process(&mut self, frame: FrameId) -> std::io::Result<std::process::ExitStatus> {
        let Some(process) = self.processes.get_mut(&frame) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "memory-governed process is not admitted",
            ));
        };
        process.confined.wait()
    }

    /// Whether one managed process tree is still running. Reaping errors are
    /// propagated rather than being mistaken for either life or successful
    /// cleanup; a persistent finalization failure must never become a hang.
    pub fn process_alive(&mut self, frame: FrameId) -> std::io::Result<bool> {
        let Some(process) = self.processes.get_mut(&frame) else {
            return Ok(false);
        };
        Ok(process.confined.try_wait()?.is_none())
    }

    /// Whether every admitted process has exited.
    pub fn drained(&mut self) -> bool {
        let mut finished = Vec::new();
        for (frame, process) in &mut self.processes {
            if process.confined.try_wait().ok().flatten().is_some() {
                finished.push(*frame);
            }
        }
        for frame in &finished {
            self.processes.remove(frame);
            self.balancer.remove(*frame);
        }
        self.processes.is_empty()
    }

    /// The configured low-frequency control-cycle interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    fn emit(&self, name: &str, attributes: BTreeMap<String, String>) {
        let context = self.shared.ids.root();
        let span = SpanRecord {
            seq: 0,
            context,
            parent: None,
            name: name.to_owned(),
            effect: None,
            attributes,
            outcome: Outcome::Dispatched,
        };
        crate::record_span(&self.shared, span);
    }

    fn emit_budget(&self, frame: FrameId, soft: u64, hard: u64) {
        let mut attributes = BTreeMap::new();
        attributes.insert("memory.frame".into(), frame.to_string());
        attributes.insert("memory.effective_soft_cap_bytes".into(), soft.to_string());
        attributes.insert("memory.effective_hard_cap_bytes".into(), hard.to_string());
        self.emit("MemoryBudgetUpdated", attributes);
    }

    fn emit_pressure(
        &self,
        action: &str,
        frame: FrameId,
        resident: u64,
        soft: u64,
        hard: u64,
        reason: &str,
    ) {
        let mut attributes = BTreeMap::new();
        attributes.insert("memory.frame".into(), frame.to_string());
        attributes.insert("memory.action".into(), action.to_owned());
        attributes.insert("memory.resident_bytes".into(), resident.to_string());
        attributes.insert("memory.effective_soft_cap_bytes".into(), soft.to_string());
        attributes.insert("memory.effective_hard_cap_bytes".into(), hard.to_string());
        attributes.insert("memory.reason".into(), reason.to_owned());
        self.emit("MemoryPressureAction", attributes);
    }

    fn emit_exceeded(&self, frame: FrameId, resident: u64, soft: u64, hard: u64, reason: &str) {
        let mut attributes = BTreeMap::new();
        attributes.insert("memory.frame".into(), frame.to_string());
        attributes.insert("memory.resident_bytes".into(), resident.to_string());
        attributes.insert("memory.effective_soft_cap_bytes".into(), soft.to_string());
        attributes.insert("memory.effective_hard_cap_bytes".into(), hard.to_string());
        attributes.insert("memory.reason".into(), reason.to_owned());
        self.emit("ResourceBudgetExceeded", attributes);
    }

    fn emit_terminal_measurement(&self, frame: FrameId, measured: TreeMemoryMeasurement) {
        let reason = measured
            .exceeded
            .map(|reason| format!("{reason:?}"))
            .unwrap_or_else(|| "resource_budget_exceeded".to_owned());
        let soft = measured.effective_soft_cap_bytes.unwrap_or(0);
        let hard = measured.effective_hard_cap_bytes.unwrap_or(0);
        // A platform guard performs the terminal eviction itself when a hard
        // enforcement boundary is crossed. That autonomous actuation is still
        // a first-class memory-pressure action in the shell observability
        // stream, even though the balancer did not have another control cycle
        // in which to order it.
        self.emit_pressure("evict", frame, measured.resident_bytes, soft, hard, &reason);
        self.emit_exceeded(frame, measured.resident_bytes, soft, hard, &reason);
    }
}

/// A background independent control-plane loop. The sender half of workload
/// stdout/stderr remains outside this thread; only scalar sideband control
/// files or OS objects are touched here.
pub struct MemoryGovernorHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MemoryGovernorHandle {
    /// Start the control loop on its own thread.
    pub fn start<A>(mut governor: MemoryGovernor<A>) -> Self
    where
        A: Adapter + HostMemoryProbe + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = governor.control_cycle();
                    std::thread::sleep(governor.interval());
                }
            })
        };
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for MemoryGovernorHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn growth_rate(last: Option<(Instant, u64)>, now: Instant, resident: u64) -> i64 {
    let Some((then, prior)) = last else {
        return 0;
    };
    let elapsed = now.duration_since(then).as_secs_f64();
    if elapsed <= f64::EPSILON {
        return 0;
    }
    ((resident as i128 - prior as i128) as f64 / elapsed) as i64
}
