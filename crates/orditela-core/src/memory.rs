//! Deterministic host memory budgeting, weighted fair-share balancing and
//! graded memory-pressure control. The module is pure kernel logic: hosts
//! supply memory samples and process-tree measurements; all I/O and OS
//! enforcement stays outside `orditela-core`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::FrameId;

/// The portion of physical memory reserved for the operating system when the
/// twenty-percent reserve is smaller than this absolute floor.
pub const OS_MEMORY_RESERVE_FLOOR_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const PRESSURE_SMOOTHING_SHIFT: u32 = 4;
const RATIO_SCALE: u128 = 1_000;

/// Host memory pressure as classified by the embedding host.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryPressure {
    Normal,
    Elevated,
    Critical,
}

/// One host memory measurement. The core never probes the operating system;
/// the host supplies these facts at each control-cycle boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostMemorySample {
    pub physical_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: MemoryPressure,
}

/// The computed host memory pool after the mandatory operating-system
/// reserve, swap charge, pressure reduction and bounded smoothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostMemoryPool {
    pub physical_total_bytes: u64,
    pub os_reserve_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: MemoryPressure,
    pub pressure_target_bytes: u64,
    pub allocatable_bytes: u64,
}

/// The mandatory OS reserve: at least twenty percent of RAM and never below
/// four GiB. The percentage is rounded upward so the reserve is never
/// weakened by integer truncation.
pub fn os_memory_reserve_bytes(physical_total_bytes: u64) -> u64 {
    physical_total_bytes
        .div_ceil(5)
        .max(OS_MEMORY_RESERVE_FLOOR_BYTES)
}

/// Stateful host budget smoother. The first sample adopts its target exactly;
/// later increases and decreases move by at most one sixteenth of physical
/// memory per control sample, preventing instantaneous quota whiplash while
/// remaining deterministic.
#[derive(Clone, Debug, Default)]
pub struct HostMemoryBudget {
    allocatable_bytes: Option<u64>,
}

impl HostMemoryBudget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Incorporate one host memory measurement and return the resulting
    /// allocatable pool. Swap bytes are charged directly against the pool;
    /// elevated pressure targets three quarters of that raw pool and critical
    /// pressure targets one half.
    pub fn observe(&mut self, sample: HostMemorySample) -> HostMemoryPool {
        let os_reserve_bytes = os_memory_reserve_bytes(sample.physical_total_bytes);
        let raw_pool = sample
            .physical_total_bytes
            .saturating_sub(os_reserve_bytes)
            .saturating_sub(sample.swap_used_bytes);
        let pressure_target_bytes = match sample.pressure {
            MemoryPressure::Normal => raw_pool,
            MemoryPressure::Elevated => scale_bytes(raw_pool, 3, 4),
            MemoryPressure::Critical => scale_bytes(raw_pool, 1, 2),
        };
        let max_step = (sample.physical_total_bytes >> PRESSURE_SMOOTHING_SHIFT).max(1);
        let allocatable_bytes = match self.allocatable_bytes {
            None => pressure_target_bytes,
            Some(current) => approach(current, pressure_target_bytes, max_step),
        };
        self.allocatable_bytes = Some(allocatable_bytes);
        HostMemoryPool {
            physical_total_bytes: sample.physical_total_bytes,
            os_reserve_bytes,
            swap_used_bytes: sample.swap_used_bytes,
            pressure: sample.pressure,
            pressure_target_bytes,
            allocatable_bytes,
        }
    }

    /// The current smoothed pool, if a sample has been observed.
    pub fn allocatable_bytes(&self) -> Option<u64> {
        self.allocatable_bytes
    }
}

fn scale_bytes(bytes: u64, numerator: u128, denominator: u128) -> u64 {
    ((bytes as u128 * numerator) / denominator) as u64
}

fn approach(current: u64, target: u64, max_step: u64) -> u64 {
    if current < target {
        current
            .saturating_add((target - current).min(max_step))
            .min(target)
    } else {
        current
            .saturating_sub((current - target).min(max_step))
            .max(target)
    }
}

/// How a managed workload prefers memory reclamation once escalation reaches
/// suspension or eviction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReclaimPolicy {
    /// Throttle, then yield for memory, then evict the process tree.
    YieldThenEvict,
    /// Throttle, then evict the process tree without an intermediate yield.
    EvictImmediately,
}

/// Static memory governance declaration for one managed frame or isolation
/// domain. A larger priority weight receives a larger weighted fair share and
/// is less preferred as a victim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryWorkload {
    pub frame: FrameId,
    pub priority_weight: u64,
    pub min_floor_bytes: u64,
    pub soft_cap_bytes: u64,
    pub hard_cap_bytes: u64,
    pub reclaim_policy: ReclaimPolicy,
}

/// One process-tree memory measurement supplied by the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryUsage {
    pub frame: FrameId,
    pub resident_bytes: u64,
    pub growth_bytes_per_second: i64,
}

/// Hysteresis controlling cap updates and escalation. Windows are consecutive
/// deterministic control observations, not wall-clock timeouts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryHysteresis {
    /// Permille band around caps and the host pool. A breach or cap change
    /// inside this band does not trigger control churn.
    pub band_milli: u32,
    /// Consecutive breach windows required before `Throttle`.
    pub throttle_windows: u32,
    /// Consecutive breach windows required before `YieldForMemory` (or an
    /// immediate-eviction policy's `EvictTree`).
    pub yield_windows: u32,
    /// Consecutive breach windows required before `EvictTree` under the
    /// graded yield-then-evict policy.
    pub evict_windows: u32,
    /// Consecutive clear windows required before a non-evicted workload's
    /// escalation state is released.
    pub release_windows: u32,
}

impl Default for MemoryHysteresis {
    fn default() -> Self {
        Self {
            band_milli: 50,
            throttle_windows: 2,
            yield_windows: 3,
            evict_windows: 4,
            release_windows: 2,
        }
    }
}

impl MemoryHysteresis {
    fn valid(self) -> bool {
        self.band_milli <= 1_000
            && self.throttle_windows > 0
            && self.throttle_windows <= self.yield_windows
            && self.yield_windows <= self.evict_windows
            && self.release_windows > 0
    }
}

/// Why memory governance input was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryGovernanceError {
    ZeroPriorityWeight(FrameId),
    InvalidCapOrdering(FrameId),
    DuplicateFrame(FrameId),
    InvalidHysteresis,
}

impl std::fmt::Display for MemoryGovernanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroPriorityWeight(frame) => {
                write!(f, "memory workload {frame} has a zero priority weight")
            }
            Self::InvalidCapOrdering(frame) => write!(
                f,
                "memory workload {frame} does not satisfy floor <= soft cap <= hard cap"
            ),
            Self::DuplicateFrame(frame) => write!(f, "memory workload {frame} is already managed"),
            Self::InvalidHysteresis => f.write_str("invalid memory hysteresis window ordering"),
        }
    }
}

impl std::error::Error for MemoryGovernanceError {}

/// Effective caps computed for one workload at one control-cycle boundary.
/// `effective_soft_cap_bytes` is the weighted max-min fair share bounded by
/// the declared soft cap; `effective_hard_cap_bytes` additionally distributes
/// otherwise idle budget as elastic borrowing bounded by the declared hard
/// cap. Their sum across all managed workloads never exceeds the host pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryAllocation {
    pub frame: FrameId,
    pub effective_soft_cap_bytes: u64,
    pub effective_hard_cap_bytes: u64,
}

/// Why a graded memory-control action was selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryControlReason {
    FairShareExceeded,
    HardCapExceeded,
    HostPressure,
    /// The host pool cannot grant this workload even one byte, so no valid
    /// enforcement cap can be installed and execution cannot continue.
    ZeroHostBudget,
}

/// A structured throttle instruction. This is resource control, not a
/// business failure of the workload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryThrottle {
    pub frame: FrameId,
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: u64,
    pub effective_hard_cap_bytes: u64,
    pub fair_share_ratio_milli: u64,
    pub growth_bytes_per_second: i64,
    pub pressure: MemoryPressure,
    pub reason: MemoryControlReason,
}

/// Structured receipt state for a memory-pressure suspension. It is a
/// first-class resource-governance outcome and must not be represented as an
/// ordinary business-code failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryPressureYielded {
    pub frame: FrameId,
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: u64,
    pub effective_hard_cap_bytes: u64,
    pub fair_share_ratio_milli: u64,
    pub growth_bytes_per_second: i64,
    pub pressure: MemoryPressure,
    pub reason: MemoryControlReason,
}

/// Structured release of a memory-pressure suspension after sustained clear
/// windows. It is the deterministic counterpart of `MemoryPressureYielded`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryResume {
    pub frame: FrameId,
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: u64,
    pub effective_hard_cap_bytes: u64,
    pub pressure: MemoryPressure,
}

/// Structured receipt state for deterministic memory eviction. It is a
/// first-class resource-governance outcome and must not be represented as an
/// ordinary business-code failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceBudgetExceeded {
    pub frame: FrameId,
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: u64,
    pub effective_hard_cap_bytes: u64,
    pub fair_share_ratio_milli: u64,
    pub growth_bytes_per_second: i64,
    pub pressure: MemoryPressure,
    pub reason: MemoryControlReason,
}

/// One deterministic memory-control action emitted by the balancer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryControlAction {
    RebalanceCap(MemoryAllocation),
    Throttle(MemoryThrottle),
    YieldForMemory(MemoryPressureYielded),
    Resume(MemoryResume),
    EvictTree(ResourceBudgetExceeded),
}

/// The complete deterministic output of one control cycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryControlDecision {
    pub pool: HostMemoryPool,
    pub allocations: Vec<MemoryAllocation>,
    pub actions: Vec<MemoryControlAction>,
    pub total_resident_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlStage {
    Calm,
    Throttled,
    Yielded,
    Evicted,
}

impl ControlStage {
    fn severity(self) -> u8 {
        match self {
            Self::Calm => 0,
            Self::Throttled => 1,
            Self::Yielded => 2,
            Self::Evicted => 3,
        }
    }
}

struct ManagedMemoryWorkload {
    spec: MemoryWorkload,
    effective_soft_cap_bytes: u64,
    effective_hard_cap_bytes: u64,
    breach_windows: u32,
    clear_windows: u32,
    stage: ControlStage,
}

/// Deterministic dynamic memory balancer for managed frames. It owns no OS
/// resources and performs no I/O; hosts feed samples and execute the returned
/// control actions through their platform enforcement layer.
pub struct MemoryBalancer {
    host_budget: HostMemoryBudget,
    hysteresis: MemoryHysteresis,
    workloads: BTreeMap<FrameId, ManagedMemoryWorkload>,
}

impl Default for MemoryBalancer {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBalancer {
    pub fn new() -> Self {
        Self {
            host_budget: HostMemoryBudget::new(),
            hysteresis: MemoryHysteresis::default(),
            workloads: BTreeMap::new(),
        }
    }

    pub fn with_hysteresis(hysteresis: MemoryHysteresis) -> Result<Self, MemoryGovernanceError> {
        if !hysteresis.valid() {
            return Err(MemoryGovernanceError::InvalidHysteresis);
        }
        Ok(Self {
            host_budget: HostMemoryBudget::new(),
            hysteresis,
            workloads: BTreeMap::new(),
        })
    }

    pub fn host_budget(&self) -> &HostMemoryBudget {
        &self.host_budget
    }

    /// Admit one workload. A duplicate frame is refused rather than silently
    /// replacing a different governance contract.
    pub fn admit(&mut self, spec: MemoryWorkload) -> Result<(), MemoryGovernanceError> {
        if spec.priority_weight == 0 {
            return Err(MemoryGovernanceError::ZeroPriorityWeight(spec.frame));
        }
        if spec.min_floor_bytes > spec.soft_cap_bytes || spec.soft_cap_bytes > spec.hard_cap_bytes {
            return Err(MemoryGovernanceError::InvalidCapOrdering(spec.frame));
        }
        if self.workloads.contains_key(&spec.frame) {
            return Err(MemoryGovernanceError::DuplicateFrame(spec.frame));
        }
        let effective_soft_cap_bytes = spec.soft_cap_bytes;
        let effective_hard_cap_bytes = spec.hard_cap_bytes;
        self.workloads.insert(
            spec.frame,
            ManagedMemoryWorkload {
                spec,
                effective_soft_cap_bytes,
                effective_hard_cap_bytes,
                breach_windows: 0,
                clear_windows: 0,
                stage: ControlStage::Calm,
            },
        );
        Ok(())
    }

    /// Stop managing a frame, e.g. after its eviction is externally proven.
    pub fn remove(&mut self, frame: FrameId) -> bool {
        self.workloads.remove(&frame).is_some()
    }

    /// Record platform proof that a rebalanced cap was applied. Until this
    /// acknowledgement arrives the effective cap remains the last successfully
    /// applied value, so unchanged desired allocations continue to produce a
    /// retry action on subsequent observations.
    pub fn note_cap_applied(&mut self, allocation: MemoryAllocation) -> bool {
        let Some(managed) = self.workloads.get_mut(&allocation.frame) else {
            return false;
        };
        managed.effective_soft_cap_bytes = allocation.effective_soft_cap_bytes;
        managed.effective_hard_cap_bytes = allocation.effective_hard_cap_bytes;
        true
    }

    /// Record platform proof that a yielded workload accepted `Resume`. The
    /// balancer deliberately keeps the workload in `Yielded` after selecting a
    /// resume action; without this acknowledgement later clear windows reissue
    /// the action instead of falsely treating the workload as running.
    pub fn note_resume_applied(&mut self, frame: FrameId) -> bool {
        let Some(managed) = self.workloads.get_mut(&frame) else {
            return false;
        };
        if managed.stage != ControlStage::Yielded {
            return false;
        }
        managed.breach_windows = 0;
        managed.clear_windows = 0;
        managed.stage = ControlStage::Calm;
        true
    }

    /// Run one deterministic control cycle over a host memory sample and
    /// process-tree measurements. Measurements for unmanaged frames are not
    /// governed here; they are outside this balancer's authority.
    pub fn observe(
        &mut self,
        sample: HostMemorySample,
        usage: &[MemoryUsage],
    ) -> MemoryControlDecision {
        let pool = self.host_budget.observe(sample);
        self.control(pool, usage)
    }

    fn control(&mut self, pool: HostMemoryPool, usage: &[MemoryUsage]) -> MemoryControlDecision {
        let usage_by_frame: BTreeMap<FrameId, MemoryUsage> = usage
            .iter()
            .filter(|sample| self.workloads.contains_key(&sample.frame))
            .map(|sample| (sample.frame, *sample))
            .collect();
        let total_resident_bytes = usage_by_frame.values().fold(0u64, |total, sample| {
            total.saturating_add(sample.resident_bytes)
        });

        let inputs: Vec<AllocationInput> = self
            .workloads
            .values()
            .map(|managed| AllocationInput {
                weight: managed.spec.priority_weight,
                floor: managed.spec.min_floor_bytes,
                soft_cap: managed.spec.soft_cap_bytes,
                hard_cap: managed.spec.hard_cap_bytes,
            })
            .collect();
        let (soft, hard) = fair_allocations(&inputs, pool.allocatable_bytes);

        // A shrinking pool can move several trees above their newly computed
        // hard caps in the same cycle. Platform enforcement must not convert
        // that shared pressure reduction into independent autonomous kills:
        // defer the lethal part of those reductions while more than one tree
        // would immediately breach, leaving victim selection to the balancer.
        let simultaneous_hard_reduction_breaches = self
            .workloads
            .values()
            .enumerate()
            .filter(|(position, managed)| {
                hard[*position] < managed.effective_hard_cap_bytes
                    && usage_by_frame
                        .get(&managed.spec.frame)
                        .is_some_and(|measured| measured.resident_bytes > hard[*position])
            })
            .count();
        let coordinate_hard_reductions = simultaneous_hard_reduction_breaches > 1;

        let mut allocations = Vec::with_capacity(self.workloads.len());
        let mut actions = Vec::new();
        for (position, managed) in self.workloads.values_mut().enumerate() {
            let soft_cap = soft[position];
            let hard_cap = hard[position];
            let allocation = MemoryAllocation {
                frame: managed.spec.frame,
                effective_soft_cap_bytes: soft_cap,
                effective_hard_cap_bytes: hard_cap,
            };
            let defer_lethal_hard_reduction = coordinate_hard_reductions
                && hard_cap < managed.effective_hard_cap_bytes
                && usage_by_frame
                    .get(&managed.spec.frame)
                    .is_some_and(|measured| measured.resident_bytes > hard_cap);
            let enforcement_hard_cap = if defer_lethal_hard_reduction {
                managed.effective_hard_cap_bytes.max(soft_cap)
            } else {
                hard_cap
            };
            let update = MemoryAllocation {
                effective_hard_cap_bytes: enforcement_hard_cap,
                ..allocation
            };
            if hard_cap != 0
                && (cap_update_required(
                    managed.effective_soft_cap_bytes,
                    soft_cap,
                    self.hysteresis.band_milli,
                ) || cap_update_required(
                    managed.effective_hard_cap_bytes,
                    enforcement_hard_cap,
                    self.hysteresis.band_milli,
                ))
            {
                actions.push(MemoryControlAction::RebalanceCap(update));
            }
            allocations.push(allocation);
        }

        let scarce = exceeds_band(
            total_resident_bytes,
            pool.allocatable_bytes,
            self.hysteresis.band_milli,
        );
        let allocation_by_frame: BTreeMap<FrameId, MemoryAllocation> = allocations
            .iter()
            .map(|allocation| (allocation.frame, *allocation))
            .collect();
        let mut candidates = Vec::new();
        for managed in self.workloads.values_mut() {
            let measured = usage_by_frame.get(&managed.spec.frame).copied();
            if allocation_by_frame
                .get(&managed.spec.frame)
                .is_some_and(|allocation| allocation.effective_hard_cap_bytes == 0)
            {
                let measured = measured.unwrap_or(MemoryUsage {
                    frame: managed.spec.frame,
                    resident_bytes: 0,
                    growth_bytes_per_second: 0,
                });
                managed.stage = ControlStage::Evicted;
                actions.push(MemoryControlAction::EvictTree(ResourceBudgetExceeded {
                    frame: managed.spec.frame,
                    resident_bytes: measured.resident_bytes,
                    effective_soft_cap_bytes: 0,
                    effective_hard_cap_bytes: 0,
                    fair_share_ratio_milli: ratio_milli(measured.resident_bytes, 0),
                    growth_bytes_per_second: measured.growth_bytes_per_second,
                    pressure: pool.pressure,
                    reason: MemoryControlReason::ZeroHostBudget,
                }));
                continue;
            }
            if managed.stage == ControlStage::Evicted {
                if let Some(measured) = measured {
                    // Eviction is pending until the host removes the frame after
                    // platform acceptance. A failed kill therefore remains a
                    // first-class retry instead of being forgotten as a completed
                    // stage transition.
                    if let Some(action) = control_action(
                        managed,
                        measured,
                        pool.pressure,
                        ControlStage::Evicted,
                        self.hysteresis.band_milli,
                    ) {
                        actions.push(action);
                    }
                }
                continue;
            }
            let Some(measured) = measured else {
                managed.clear_windows = managed.clear_windows.saturating_add(1);
                continue;
            };
            let hard_breach = exceeds_band(
                measured.resident_bytes,
                managed.effective_hard_cap_bytes,
                self.hysteresis.band_milli,
            );
            let fair_breach = scarce
                && exceeds_band(
                    measured.resident_bytes,
                    managed.effective_soft_cap_bytes,
                    self.hysteresis.band_milli,
                );
            let breaching = hard_breach || fair_breach;
            if breaching {
                managed.breach_windows = managed.breach_windows.saturating_add(1);
                managed.clear_windows = 0;
                candidates.push(VictimCandidate {
                    frame: managed.spec.frame,
                    priority_weight: managed.spec.priority_weight,
                    fair_share_ratio_milli: ratio_milli(
                        measured.resident_bytes,
                        managed.effective_soft_cap_bytes,
                    ),
                    growth_bytes_per_second: measured.growth_bytes_per_second,
                });
            } else {
                managed.clear_windows = managed.clear_windows.saturating_add(1);
                if managed.stage != ControlStage::Evicted
                    && managed.clear_windows >= self.hysteresis.release_windows
                {
                    if managed.stage == ControlStage::Yielded {
                        actions.push(MemoryControlAction::Resume(MemoryResume {
                            frame: managed.spec.frame,
                            resident_bytes: measured.resident_bytes,
                            effective_soft_cap_bytes: managed.effective_soft_cap_bytes,
                            effective_hard_cap_bytes: managed.effective_hard_cap_bytes,
                            pressure: pool.pressure,
                        }));
                        // Resume is only a pending platform command until the
                        // host acknowledges acceptance. Restart the clear-window
                        // count so a failed write is reissued deterministically.
                        managed.clear_windows = 0;
                    } else {
                        managed.breach_windows = 0;
                        managed.clear_windows = 0;
                        managed.stage = ControlStage::Calm;
                    }
                }
            }
        }

        candidates.sort_by(compare_victims);
        if let Some(candidate) = candidates.first().copied()
            && let Some(managed) = self.workloads.get_mut(&candidate.frame)
        {
            let target = escalation_target(
                managed.breach_windows,
                self.hysteresis,
                managed.spec.reclaim_policy,
                managed.stage,
            );
            if target.severity() > managed.stage.severity()
                && let Some(action) = control_action(
                    managed,
                    usage_by_frame[&candidate.frame],
                    pool.pressure,
                    target,
                    self.hysteresis.band_milli,
                )
            {
                managed.stage = target;
                actions.push(action);
            }
        }

        MemoryControlDecision {
            pool,
            allocations,
            actions,
            total_resident_bytes,
        }
    }
}

#[derive(Clone, Copy)]
struct VictimCandidate {
    frame: FrameId,
    priority_weight: u64,
    fair_share_ratio_milli: u64,
    growth_bytes_per_second: i64,
}

fn compare_victims(left: &VictimCandidate, right: &VictimCandidate) -> std::cmp::Ordering {
    left.priority_weight
        .cmp(&right.priority_weight)
        .then_with(|| {
            right
                .fair_share_ratio_milli
                .cmp(&left.fair_share_ratio_milli)
        })
        .then_with(|| {
            right
                .growth_bytes_per_second
                .cmp(&left.growth_bytes_per_second)
        })
        .then_with(|| left.frame.cmp(&right.frame))
}

fn escalation_target(
    breach_windows: u32,
    hysteresis: MemoryHysteresis,
    reclaim_policy: ReclaimPolicy,
    current_stage: ControlStage,
) -> ControlStage {
    let threshold_target = if breach_windows >= hysteresis.evict_windows {
        ControlStage::Evicted
    } else if breach_windows >= hysteresis.yield_windows {
        match reclaim_policy {
            ReclaimPolicy::YieldThenEvict => ControlStage::Yielded,
            ReclaimPolicy::EvictImmediately => ControlStage::Evicted,
        }
    } else if breach_windows >= hysteresis.throttle_windows {
        ControlStage::Throttled
    } else {
        ControlStage::Calm
    };
    if threshold_target.severity() > current_stage.severity() {
        next_control_stage(current_stage, reclaim_policy)
    } else {
        threshold_target
    }
}

fn next_control_stage(current_stage: ControlStage, reclaim_policy: ReclaimPolicy) -> ControlStage {
    match current_stage {
        ControlStage::Calm => ControlStage::Throttled,
        ControlStage::Throttled => match reclaim_policy {
            ReclaimPolicy::YieldThenEvict => ControlStage::Yielded,
            ReclaimPolicy::EvictImmediately => ControlStage::Evicted,
        },
        ControlStage::Yielded | ControlStage::Evicted => ControlStage::Evicted,
    }
}

fn control_action(
    managed: &ManagedMemoryWorkload,
    measured: MemoryUsage,
    pressure: MemoryPressure,
    target: ControlStage,
    band_milli: u32,
) -> Option<MemoryControlAction> {
    let reason = if exceeds_band(
        measured.resident_bytes,
        managed.effective_hard_cap_bytes,
        band_milli,
    ) {
        MemoryControlReason::HardCapExceeded
    } else if pressure != MemoryPressure::Normal {
        MemoryControlReason::HostPressure
    } else {
        MemoryControlReason::FairShareExceeded
    };
    let fair_share_ratio_milli =
        ratio_milli(measured.resident_bytes, managed.effective_soft_cap_bytes);
    match target {
        ControlStage::Calm => None,
        ControlStage::Throttled => Some(MemoryControlAction::Throttle(MemoryThrottle {
            frame: managed.spec.frame,
            resident_bytes: measured.resident_bytes,
            effective_soft_cap_bytes: managed.effective_soft_cap_bytes,
            effective_hard_cap_bytes: managed.effective_hard_cap_bytes,
            fair_share_ratio_milli,
            growth_bytes_per_second: measured.growth_bytes_per_second,
            pressure,
            reason,
        })),
        ControlStage::Yielded => Some(MemoryControlAction::YieldForMemory(MemoryPressureYielded {
            frame: managed.spec.frame,
            resident_bytes: measured.resident_bytes,
            effective_soft_cap_bytes: managed.effective_soft_cap_bytes,
            effective_hard_cap_bytes: managed.effective_hard_cap_bytes,
            fair_share_ratio_milli,
            growth_bytes_per_second: measured.growth_bytes_per_second,
            pressure,
            reason,
        })),
        ControlStage::Evicted => Some(MemoryControlAction::EvictTree(ResourceBudgetExceeded {
            frame: managed.spec.frame,
            resident_bytes: measured.resident_bytes,
            effective_soft_cap_bytes: managed.effective_soft_cap_bytes,
            effective_hard_cap_bytes: managed.effective_hard_cap_bytes,
            fair_share_ratio_milli,
            growth_bytes_per_second: measured.growth_bytes_per_second,
            pressure,
            reason,
        })),
    }
}

fn exceeds_band(value: u64, limit: u64, band_milli: u32) -> bool {
    (value as u128) * RATIO_SCALE > (limit as u128) * (RATIO_SCALE + band_milli as u128)
}

fn ratio_milli(value: u64, baseline: u64) -> u64 {
    if baseline == 0 {
        return if value == 0 { 0 } else { u64::MAX };
    }
    ((value as u128) * RATIO_SCALE / (baseline as u128)).min(u64::MAX as u128) as u64
}

fn cap_update_required(old: u64, new: u64, band_milli: u32) -> bool {
    if old == new {
        return false;
    }
    if old == 0 {
        return true;
    }
    let difference = old.abs_diff(new) as u128;
    difference * RATIO_SCALE > (old as u128) * (band_milli as u128)
}

#[derive(Clone, Copy)]
struct AllocationInput {
    weight: u64,
    floor: u64,
    soft_cap: u64,
    hard_cap: u64,
}

fn fair_allocations(inputs: &[AllocationInput], budget: u64) -> (Vec<u64>, Vec<u64>) {
    let soft_input: Vec<CapInput> = inputs
        .iter()
        .map(|input| CapInput {
            weight: input.weight,
            floor: input.floor,
            cap: input.soft_cap,
        })
        .collect();
    let soft = allocate_with_floors(&soft_input, budget);
    let hard_input: Vec<CapInput> = inputs
        .iter()
        .zip(soft.iter().copied())
        .map(|(input, soft_cap)| CapInput {
            weight: input.weight,
            floor: soft_cap,
            cap: input.hard_cap,
        })
        .collect();
    let hard = allocate_with_floors(&hard_input, budget);
    (soft, hard)
}

#[derive(Clone, Copy)]
struct CapInput {
    weight: u64,
    floor: u64,
    cap: u64,
}

fn allocate_with_floors(inputs: &[CapInput], budget: u64) -> Vec<u64> {
    let floor_sum = inputs
        .iter()
        .fold(0u128, |sum, input| sum + input.floor as u128);
    if floor_sum <= budget as u128 {
        let residual_budget = budget - floor_sum as u64;
        let weights: Vec<u64> = inputs.iter().map(|input| input.weight).collect();
        let residual_caps: Vec<u64> = inputs
            .iter()
            .map(|input| input.cap.saturating_sub(input.floor))
            .collect();
        let residual = weighted_max_min(&weights, &residual_caps, residual_budget);
        inputs
            .iter()
            .zip(residual)
            .map(|(input, residual)| input.floor.saturating_add(residual).min(input.cap))
            .collect()
    } else {
        let weights: Vec<u64> = inputs.iter().map(|input| input.weight).collect();
        let floors: Vec<u64> = inputs.iter().map(|input| input.floor).collect();
        weighted_max_min(&weights, &floors, budget)
    }
}

/// Exact integer weighted max-min fair share. Items are sorted once by their
/// saturation ratio `cap / weight` (O(N log N)); saturated groups are then
/// fixed in one pass and the final active group receives a largest-remainder
/// integer proportional share. No iterative rescaling or floating point is
/// used, making ties and rounding deterministic.
fn weighted_max_min(weights: &[u64], caps: &[u64], budget: u64) -> Vec<u64> {
    let len = weights.len().min(caps.len());
    let mut allocations = vec![0u64; len];
    if len == 0 || budget == 0 {
        return allocations;
    }
    let cap_sum = caps[..len]
        .iter()
        .fold(0u128, |sum, cap| sum + *cap as u128);
    if cap_sum <= budget as u128 {
        allocations.copy_from_slice(&caps[..len]);
        return allocations;
    }

    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by(|left, right| {
        compare_ratio(caps[*left], weights[*left], caps[*right], weights[*right])
            .then_with(|| left.cmp(right))
    });

    let mut active_weight = weights[..len]
        .iter()
        .fold(0u128, |sum, weight| sum + *weight as u128);
    let mut saturated_sum = 0u128;
    let mut position = 0usize;
    while position < len {
        let first = order[position];
        let boundary_cap = caps[first];
        let boundary_weight = weights[first];
        if active_weight == 0 {
            break;
        }
        let remaining = (budget as u128).saturating_sub(saturated_sum);
        let boundary_fits = compare_fraction(
            boundary_cap as u128,
            boundary_weight as u128,
            remaining,
            active_weight,
        ) != Ordering::Greater;
        if !boundary_fits {
            break;
        }

        let mut end = position + 1;
        while end < len
            && same_ratio(
                caps[first],
                weights[first],
                caps[order[end]],
                weights[order[end]],
            )
        {
            end += 1;
        }
        for index in order[position..end].iter().copied() {
            saturated_sum += caps[index] as u128;
            active_weight = active_weight.saturating_sub(weights[index] as u128);
            allocations[index] = caps[index];
        }
        position = end;
    }

    if position < len && active_weight > 0 {
        let remaining = budget as u128 - saturated_sum;
        let active: Vec<usize> = order[position..].to_vec();
        let mut distributed = 0u128;
        let mut shares: Vec<ProportionalShare> = active
            .iter()
            .map(|index| {
                let numerator = remaining * weights[*index] as u128;
                let base = numerator / active_weight;
                allocations[*index] = base.min(caps[*index] as u128) as u64;
                distributed += allocations[*index] as u128;
                ProportionalShare {
                    index: *index,
                    remainder: numerator % active_weight,
                }
            })
            .collect();
        let mut leftover = remaining.saturating_sub(distributed);
        shares.sort_by(|left, right| {
            right
                .remainder
                .cmp(&left.remainder)
                .then_with(|| left.index.cmp(&right.index))
        });
        for share in shares {
            if leftover == 0 {
                break;
            }
            if allocations[share.index] < caps[share.index] {
                allocations[share.index] += 1;
                leftover -= 1;
            }
        }
    }
    allocations
}

/// Compare two positive rational numbers exactly without forming products that
/// can exceed `u128`. The allocator's active weight and saturated usage are
/// aggregate values, so naive cross-multiplication can overflow even though a
/// single `u64 * u64` ratio comparison cannot. This continued-fraction
/// comparison uses only division and remainder and terminates through the same
/// descent as the Euclidean algorithm.
fn compare_fraction(
    left_numerator: u128,
    left_denominator: u128,
    right_numerator: u128,
    right_denominator: u128,
) -> Ordering {
    debug_assert!(left_denominator > 0);
    debug_assert!(right_denominator > 0);
    if left_numerator == 0 || right_numerator == 0 {
        return left_numerator.cmp(&right_numerator);
    }
    let left_quotient = left_numerator / left_denominator;
    let right_quotient = right_numerator / right_denominator;
    if left_quotient != right_quotient {
        return left_quotient.cmp(&right_quotient);
    }
    let left_remainder = left_numerator % left_denominator;
    let right_remainder = right_numerator % right_denominator;
    match (left_remainder, right_remainder) {
        (0, 0) => Ordering::Equal,
        (0, _) => Ordering::Less,
        (_, 0) => Ordering::Greater,
        _ => compare_fraction(
            left_denominator,
            left_remainder,
            right_denominator,
            right_remainder,
        )
        .reverse(),
    }
}

struct ProportionalShare {
    index: usize,
    remainder: u128,
}

fn compare_ratio(
    left_cap: u64,
    left_weight: u64,
    right_cap: u64,
    right_weight: u64,
) -> std::cmp::Ordering {
    (left_cap as u128 * right_weight as u128).cmp(&(right_cap as u128 * left_weight as u128))
}

fn same_ratio(left_cap: u64, left_weight: u64, right_cap: u64, right_weight: u64) -> bool {
    left_cap as u128 * right_weight as u128 == right_cap as u128 * left_weight as u128
}
