//! Resource-limit contracts and platform control plumbing.
//!
//! The types here are deliberately small scalar contracts: the kernel
//! balancer computes effective budgets elsewhere, while this crate proves
//! that a declared budget is enforced by the operating system. No helper is
//! allowed to treat an unsupported dimension as a warning.

use std::fmt;
use std::path::PathBuf;

use crate::Refusal;

/// Resource limits declared for one isolation domain. `memory_low_bytes` is
/// the best-effort protection floor used by Linux `memory.low`; the soft and
/// hard caps are enforcement boundaries. `None` means that dimension is not
/// declared. When both memory caps are present they must be ordered.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceLimits {
    pub memory_low_bytes: Option<u64>,
    pub memory_soft_cap_bytes: Option<u64>,
    pub memory_hard_cap_bytes: Option<u64>,
    pub swap_max_bytes: Option<u64>,
    pub max_pids: Option<u64>,
}

impl ResourceLimits {
    /// No resource enforcement dimensions declared.
    pub const NONE: Self = Self {
        memory_low_bytes: None,
        memory_soft_cap_bytes: None,
        memory_hard_cap_bytes: None,
        swap_max_bytes: None,
        max_pids: None,
    };

    /// Whether any resource dimension requires OS enforcement.
    pub fn requires_enforcement(self) -> bool {
        self.memory_low_bytes.is_some()
            || self.memory_soft_cap_bytes.is_some()
            || self.memory_hard_cap_bytes.is_some()
            || self.swap_max_bytes.is_some()
            || self.max_pids.is_some()
    }

    /// Validate scalar ordering and reject zero caps that would otherwise
    /// become a confusing immediate-kill placement.
    pub fn validate(self) -> Result<(), ResourceLimitError> {
        for (name, value) in [
            ("memory_low_bytes", self.memory_low_bytes),
            ("memory_soft_cap_bytes", self.memory_soft_cap_bytes),
            ("memory_hard_cap_bytes", self.memory_hard_cap_bytes),
            ("swap_max_bytes", self.swap_max_bytes),
            ("max_pids", self.max_pids),
        ] {
            if value == Some(0) {
                return Err(ResourceLimitError::ZeroValue(name));
            }
        }
        if let (Some(low), Some(soft)) = (self.memory_low_bytes, self.memory_soft_cap_bytes)
            && low > soft
        {
            return Err(ResourceLimitError::InvalidOrdering(
                "memory_low_bytes must not exceed memory_soft_cap_bytes",
            ));
        }
        if let (Some(soft), Some(hard)) = (self.memory_soft_cap_bytes, self.memory_hard_cap_bytes)
            && soft > hard
        {
            return Err(ResourceLimitError::InvalidOrdering(
                "memory_soft_cap_bytes must not exceed memory_hard_cap_bytes",
            ));
        }
        if let (Some(low), Some(hard)) = (self.memory_low_bytes, self.memory_hard_cap_bytes)
            && low > hard
        {
            return Err(ResourceLimitError::InvalidOrdering(
                "memory_low_bytes must not exceed memory_hard_cap_bytes",
            ));
        }
        Ok(())
    }

    /// Encode a complete dynamic-update record. Absent dimensions explicitly
    /// clear their platform caps; this is a replacement record, not a patch.
    pub fn control_record(self) -> String {
        format!(
            "memory_low_bytes={} memory_soft_cap_bytes={} memory_hard_cap_bytes={} swap_max_bytes={} max_pids={}\n",
            scalar(self.memory_low_bytes),
            scalar(self.memory_soft_cap_bytes),
            scalar(self.memory_hard_cap_bytes),
            scalar(self.swap_max_bytes),
            scalar(self.max_pids),
        )
    }

    /// Parse a complete dynamic-update record emitted by `control_record`.
    pub fn parse_control_record(text: &str) -> Result<Self, ResourceLimitError> {
        let mut limits = Self::NONE;
        let mut seen = [false; 5];
        for token in text.split_whitespace() {
            let Some((name, value)) = token.split_once('=') else {
                return Err(ResourceLimitError::Malformed);
            };
            let parsed = parse_scalar(value)?;
            match name {
                "memory_low_bytes" => {
                    if seen[0] {
                        return Err(ResourceLimitError::Malformed);
                    }
                    seen[0] = true;
                    limits.memory_low_bytes = parsed;
                }
                "memory_soft_cap_bytes" => {
                    if seen[1] {
                        return Err(ResourceLimitError::Malformed);
                    }
                    seen[1] = true;
                    limits.memory_soft_cap_bytes = parsed;
                }
                "memory_hard_cap_bytes" => {
                    if seen[2] {
                        return Err(ResourceLimitError::Malformed);
                    }
                    seen[2] = true;
                    limits.memory_hard_cap_bytes = parsed;
                }
                "swap_max_bytes" => {
                    if seen[3] {
                        return Err(ResourceLimitError::Malformed);
                    }
                    seen[3] = true;
                    limits.swap_max_bytes = parsed;
                }
                "max_pids" => {
                    if seen[4] {
                        return Err(ResourceLimitError::Malformed);
                    }
                    seen[4] = true;
                    limits.max_pids = parsed;
                }
                _ => return Err(ResourceLimitError::Malformed),
            }
        }
        if !seen.into_iter().all(|present| present) {
            return Err(ResourceLimitError::Malformed);
        }
        limits.validate()?;
        Ok(limits)
    }
}

fn scalar(value: Option<u64>) -> String {
    value.map_or_else(|| "max".to_owned(), |value| value.to_string())
}

fn parse_scalar(text: &str) -> Result<Option<u64>, ResourceLimitError> {
    if text == "max" {
        return Ok(None);
    }
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| ResourceLimitError::Malformed)
}

/// Why a resource-limit declaration or update record is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceLimitError {
    ZeroValue(&'static str),
    InvalidOrdering(&'static str),
    UnsupportedDimension(&'static str),
    Malformed,
}

impl fmt::Display for ResourceLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroValue(name) => write!(f, "{name} must be nonzero when declared"),
            Self::InvalidOrdering(message) => f.write_str(message),
            Self::UnsupportedDimension(message) => f.write_str(message),
            Self::Malformed => f.write_str("malformed resource-limit record"),
        }
    }
}

impl std::error::Error for ResourceLimitError {}

/// Why a process tree exceeded its resource budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceBudgetReason {
    HardCapExceeded,
    HostCriticalPressure,
    /// The kernel OOM killer terminated a member without same-interval
    /// evidence that this leaf reached its own `memory.max` boundary. Linux
    /// `oom_kill` counts victims of any OOM killer, including host-wide OOM.
    HostOomKilled,
    PidLimitExceeded,
}

impl ResourceBudgetReason {
    fn as_token(self) -> &'static str {
        match self {
            Self::HardCapExceeded => "hard_cap",
            Self::HostCriticalPressure => "host_critical_pressure",
            Self::HostOomKilled => "host_oom_killed",
            Self::PidLimitExceeded => "pid_limit",
        }
    }

    fn parse(token: &str) -> Option<Self> {
        match token {
            "hard_cap" => Some(Self::HardCapExceeded),
            "host_critical_pressure" => Some(Self::HostCriticalPressure),
            "host_oom_killed" => Some(Self::HostOomKilled),
            "pid_limit" => Some(Self::PidLimitExceeded),
            _ => None,
        }
    }
}

/// Structured evidence that controlled throttling started.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceThrottle {
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: Option<u64>,
    pub effective_hard_cap_bytes: Option<u64>,
    pub process_count: u64,
    pub duty_milli: u32,
}

/// Structured evidence that the complete process tree was evicted for a
/// resource budget breach. This is a resource-governance result, not an
/// ordinary application exit status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceBudgetExceeded {
    pub resident_bytes: u64,
    pub effective_soft_cap_bytes: Option<u64>,
    pub effective_hard_cap_bytes: Option<u64>,
    pub process_count: u64,
    pub reason: ResourceBudgetReason,
}

/// A memory-enforcement event emitted by a platform guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceEvent {
    Throttle(ResourceThrottle),
    Exceeded(ResourceBudgetExceeded),
}

const EVENT_PREFIX: &str = "ORDITELA_MEMORY_EVENT";

/// Encode one event as a single stable machine-readable line.
pub fn encode_resource_event(event: ResourceEvent) -> String {
    match event {
        ResourceEvent::Throttle(throttle) => format!(
            "{EVENT_PREFIX} kind=throttle resident_bytes={} soft_cap_bytes={} hard_cap_bytes={} process_count={} duty_milli={}",
            throttle.resident_bytes,
            scalar(throttle.effective_soft_cap_bytes),
            scalar(throttle.effective_hard_cap_bytes),
            throttle.process_count,
            throttle.duty_milli,
        ),
        ResourceEvent::Exceeded(exceeded) => format!(
            "{EVENT_PREFIX} kind=exceeded reason={} resident_bytes={} soft_cap_bytes={} hard_cap_bytes={} process_count={}",
            exceeded.reason.as_token(),
            exceeded.resident_bytes,
            scalar(exceeded.effective_soft_cap_bytes),
            scalar(exceeded.effective_hard_cap_bytes),
            exceeded.process_count,
        ),
    }
}

/// Parse one machine-readable guard event line.
pub fn parse_resource_event(line: &str) -> Option<ResourceEvent> {
    let fields = line.strip_prefix(EVENT_PREFIX)?.split_whitespace();
    let mut kind = None;
    let mut reason = None;
    let mut resident_bytes = None;
    let mut soft_cap = None;
    let mut hard_cap = None;
    let mut process_count = None;
    let mut duty_milli = None;
    for field in fields {
        let (name, value) = field.split_once('=')?;
        match name {
            "kind" => kind = Some(value),
            "reason" => reason = ResourceBudgetReason::parse(value),
            "resident_bytes" => resident_bytes = value.parse::<u64>().ok(),
            "soft_cap_bytes" => soft_cap = parse_scalar(value).ok(),
            "hard_cap_bytes" => hard_cap = parse_scalar(value).ok(),
            "process_count" => process_count = value.parse::<u64>().ok(),
            "duty_milli" => duty_milli = value.parse::<u32>().ok(),
            _ => return None,
        }
    }
    match kind? {
        "throttle" => Some(ResourceEvent::Throttle(ResourceThrottle {
            resident_bytes: resident_bytes?,
            effective_soft_cap_bytes: soft_cap?,
            effective_hard_cap_bytes: hard_cap?,
            process_count: process_count?,
            duty_milli: duty_milli?,
        })),
        "exceeded" => Some(ResourceEvent::Exceeded(ResourceBudgetExceeded {
            resident_bytes: resident_bytes?,
            effective_soft_cap_bytes: soft_cap?,
            effective_hard_cap_bytes: hard_cap?,
            process_count: process_count?,
            reason: reason?,
        })),
        _ => None,
    }
}

/// Host memory pressure as classified by the platform adapter. The mapping
/// from OS-specific pressure signals to these three levels is part of the
/// adapter contract; embedders consume only this normalized fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostMemoryPressure {
    Normal,
    Elevated,
    Critical,
}

impl HostMemoryPressure {
    fn as_token(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
        }
    }

    fn parse(token: &str) -> Option<Self> {
        match token {
            "normal" => Some(Self::Normal),
            "elevated" => Some(Self::Elevated),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// One normalized host memory measurement supplied by the platform adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostMemoryStatus {
    pub physical_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: HostMemoryPressure,
}

/// Encode a host measurement as the helper/machine contract lines.
pub fn encode_host_memory_status(status: HostMemoryStatus) -> String {
    format!(
        "physical_total_bytes={}\nswap_used_bytes={}\npressure={}\n",
        status.physical_total_bytes,
        status.swap_used_bytes,
        status.pressure.as_token(),
    )
}

/// Parse the helper/machine host-measurement contract.
pub fn parse_host_memory_status(text: &str) -> Option<HostMemoryStatus> {
    let mut physical_total_bytes = None;
    let mut swap_used_bytes = None;
    let mut pressure = None;
    for line in text.lines() {
        let (name, value) = line.split_once('=')?;
        match name {
            "physical_total_bytes" => physical_total_bytes = value.parse::<u64>().ok(),
            "swap_used_bytes" => swap_used_bytes = value.parse::<u64>().ok(),
            "pressure" => pressure = HostMemoryPressure::parse(value),
            _ => return None,
        }
    }
    Some(HostMemoryStatus {
        physical_total_bytes: physical_total_bytes?,
        swap_used_bytes: swap_used_bytes?,
        pressure: pressure?,
    })
}

/// The platform adapter surface that probes normalized host memory pressure.
pub trait HostMemoryProbe {
    fn host_memory_status(&self) -> Result<HostMemoryStatus, Refusal>;
}

/// Why a process tree was terminally evicted by its platform guard.
pub type TreeEvictionReason = ResourceBudgetReason;

/// One control-plane process-tree memory measurement. This is deliberately
/// separate from bulk stdout/stderr: shell control loops read this scalar
/// sideband instead of parsing high-throughput workload output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeMemoryMeasurement {
    pub resident_bytes: u64,
    pub process_count: u64,
    pub effective_soft_cap_bytes: Option<u64>,
    pub effective_hard_cap_bytes: Option<u64>,
    pub exceeded: Option<TreeEvictionReason>,
}

/// Encode one measurement for the platform guard's scalar status file.
pub fn encode_tree_memory_measurement(measurement: TreeMemoryMeasurement) -> String {
    format!(
        "resident_bytes={} process_count={} effective_soft_cap={} effective_hard_cap={} exceeded={}\n",
        measurement.resident_bytes,
        measurement.process_count,
        measurement
            .effective_soft_cap_bytes
            .map(|cap| cap.to_string())
            .unwrap_or_else(|| "-".to_owned()),
        measurement
            .effective_hard_cap_bytes
            .map(|cap| cap.to_string())
            .unwrap_or_else(|| "-".to_owned()),
        measurement
            .exceeded
            .map(|reason| reason.as_token())
            .unwrap_or("-"),
    )
}

/// Parse the scalar status-file measurement emitted by a platform guard.
pub fn parse_tree_memory_measurement(text: &str) -> Option<TreeMemoryMeasurement> {
    fn optional_cap(value: &str) -> Option<Option<u64>> {
        if value == "-" {
            Some(None)
        } else {
            value.parse::<u64>().ok().map(Some)
        }
    }

    let mut resident_bytes = None;
    let mut process_count = None;
    let mut effective_soft_cap_bytes = None;
    let mut effective_hard_cap_bytes = None;
    let mut exceeded = None;
    for token in text.split_whitespace() {
        let (name, value) = token.split_once('=')?;
        match name {
            "resident_bytes" => resident_bytes = value.parse::<u64>().ok(),
            "process_count" => process_count = value.parse::<u64>().ok(),
            "effective_soft_cap" => effective_soft_cap_bytes = optional_cap(value),
            "effective_hard_cap" => effective_hard_cap_bytes = optional_cap(value),
            "exceeded" => {
                exceeded = Some(if value == "-" {
                    None
                } else {
                    Some(ResourceBudgetReason::parse(value)?)
                });
            }
            _ => return None,
        }
    }
    Some(TreeMemoryMeasurement {
        resident_bytes: resident_bytes?,
        process_count: process_count?,
        effective_soft_cap_bytes: effective_soft_cap_bytes?,
        effective_hard_cap_bytes: effective_hard_cap_bytes?,
        exceeded: exceeded?,
    })
}

/// A memory-pressure control action applied to a live process tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryTreePressureAction {
    /// Ordinary execution; any platform yield/freezer state is released.
    Resume,
    /// Hold the process tree without destroying its memory image.
    YieldForMemory,
    /// Terminate the complete process tree as a resource-governance action.
    EvictTree,
}

#[cfg(target_os = "macos")]
impl MemoryTreePressureAction {
    fn as_token(self) -> &'static str {
        match self {
            Self::Resume => "resume",
            Self::YieldForMemory => "yield",
            Self::EvictTree => "evict",
        }
    }
}

/// Find the structured resource-budget result in child output. Guard events
/// are emitted on stderr; stdout is accepted as well so tests and embedders
/// can use either captured stream without depending on fd routing.
pub fn extract_resource_budget_exceeded(
    stdout: &[u8],
    stderr: &[u8],
) -> Option<ResourceBudgetExceeded> {
    [stdout, stderr].into_iter().find_map(|bytes| {
        String::from_utf8_lossy(bytes)
            .lines()
            .find_map(|line| match parse_resource_event(line) {
                Some(ResourceEvent::Exceeded(exceeded)) => Some(exceeded),
                _ => None,
            })
    })
}

/// Parse one numeric value from a cgroup v2 `memory.events`-style key/value
/// file. The kernel format is one unsigned decimal value per named line.
#[cfg(any(target_os = "linux", test))]
fn cgroup_events_value(text: &str, wanted: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let name = parts.next()?;
        let value = parts.next()?;
        if parts.next().is_some() || name != wanted {
            return None;
        }
        value.parse::<u64>().ok()
    })
}

/// Cgroup v2 memory-event counters relevant to terminal OOM evidence.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CgroupMemoryEvents {
    oom: u64,
    oom_kill: u64,
    oom_group_kill: u64,
}

#[cfg(any(target_os = "linux", test))]
impl CgroupMemoryEvents {
    fn delta_since(self, previous: Self) -> Self {
        Self {
            oom: self.oom.saturating_sub(previous.oom),
            oom_kill: self.oom_kill.saturating_sub(previous.oom_kill),
            oom_group_kill: self.oom_group_kill.saturating_sub(previous.oom_group_kill),
        }
    }
}

/// Parse cgroup memory-event evidence. `oom_kill` alone means only that some
/// OOM killer — possibly the host-wide killer — terminated a member. A local
/// hard-cap classification requires same-interval `oom` or group-OOM evidence.
#[cfg(any(target_os = "linux", test))]
fn parse_cgroup_memory_events(text: &str) -> Option<CgroupMemoryEvents> {
    Some(CgroupMemoryEvents {
        oom: cgroup_events_value(text, "oom").unwrap_or(0),
        oom_kill: cgroup_events_value(text, "oom_kill")?,
        oom_group_kill: cgroup_events_value(text, "oom_group_kill").unwrap_or(0),
    })
}

/// The cgroup v2 file writes for a complete resource update. Every entry is
/// present so an update can clear dimensions as well as lower or raise them.
pub fn linux_cgroup_writes(limits: ResourceLimits) -> Vec<(&'static str, String)> {
    vec![
        (
            "memory.low",
            limits.memory_low_bytes.unwrap_or(0).to_string(),
        ),
        ("memory.high", scalar(limits.memory_soft_cap_bytes)),
        ("memory.max", scalar(limits.memory_hard_cap_bytes)),
        ("memory.swap.max", scalar(limits.swap_max_bytes)),
        ("pids.max", scalar(limits.max_pids)),
    ]
}

/// The leaf cgroup path owned by one confined zygote process.
pub fn linux_cgroup_path(root: impl Into<PathBuf>, pid: u32) -> PathBuf {
    root.into().join(format!("orditela-{pid}"))
}

/// The current job-wide memory limit Windows should write. The soft cap is
/// the balancer-controlled operating point and is always bounded by the hard
/// cap; without a soft cap the hard cap is the operating point.
pub fn windows_job_memory_limit(limits: ResourceLimits) -> Option<u64> {
    limits
        .memory_soft_cap_bytes
        .or(limits.memory_hard_cap_bytes)
}

/// The deterministic name of the Job Object bound to one resource-owner identity.
pub fn windows_job_name(owner_pid: u32) -> String {
    format!(r"Local\orditela-winbox-job-{owner_pid}")
}

/// The winbox placement argument binding its Job Object to a stable external
/// resource-owner identity.
pub fn windows_job_owner_arg(owner_pid: u32) -> String {
    format!("--job-owner-pid={owner_pid}")
}

/// Arguments for one complete Windows Job Object memory/pids update. Linux
/// memory.low and per-process swap are not Windows Job Object dimensions, so
/// declaring them is a contract error rather than a silent omission.
pub fn windows_job_control_args(
    winbox_owner_pid: u32,
    limits: ResourceLimits,
    preserve_active_process: bool,
) -> Result<Vec<String>, ResourceLimitError> {
    limits.validate()?;
    if limits.memory_low_bytes.is_some() || limits.swap_max_bytes.is_some() {
        return Err(ResourceLimitError::UnsupportedDimension(
            "memory_low_bytes and swap_max_bytes are not enforceable through a Windows Job Object",
        ));
    }
    Ok(vec![
        "--job-control".to_owned(),
        winbox_owner_pid.to_string(),
        format!("--memory-soft={}", scalar(limits.memory_soft_cap_bytes)),
        format!("--memory-hard={}", scalar(limits.memory_hard_cap_bytes)),
        format!("--max-pids={}", scalar(limits.max_pids)),
        format!(
            "--preserve-active-process={}",
            u8::from(preserve_active_process)
        ),
    ])
}

/// Arguments for querying a named Windows Job Object's current and peak
/// memory usage through the owning winbox helper.
pub fn windows_job_query_args(winbox_owner_pid: u32) -> Vec<String> {
    vec!["--job-query".to_owned(), winbox_owner_pid.to_string()]
}

/// Arguments for terminating every process in a named Windows Job Object.
pub fn windows_job_terminate_args(winbox_owner_pid: u32) -> Vec<String> {
    vec!["--job-terminate".to_owned(), winbox_owner_pid.to_string()]
}

/// Linux zygote resource arguments, excluding the cgroup root. Keeping this
/// generation pure lets offline contract tests verify the exact enforcement
/// surface without requiring a Linux host.
pub fn linux_resource_args(limits: ResourceLimits) -> Vec<String> {
    vec![
        format!("--memory-low={}", scalar(limits.memory_low_bytes)),
        format!("--memory-soft={}", scalar(limits.memory_soft_cap_bytes)),
        format!("--memory-hard={}", scalar(limits.memory_hard_cap_bytes)),
        format!("--swap-max={}", scalar(limits.swap_max_bytes)),
        format!("--max-pids={}", scalar(limits.max_pids)),
    ]
}

/// Windows winbox initial-placement resource arguments.
pub fn windows_resource_args(limits: ResourceLimits) -> Vec<String> {
    vec![
        format!("--memory-soft={}", scalar(limits.memory_soft_cap_bytes)),
        format!("--memory-hard={}", scalar(limits.memory_hard_cap_bytes)),
        format!("--max-pids={}", scalar(limits.max_pids)),
    ]
}

/// Arguments passed to `orditela-darwin-guard` before `--` and the confined
/// command. The record is complete so helper behavior exactly mirrors the
/// declared contract rather than relying on environment state.
pub fn darwin_guard_args(limits: ResourceLimits) -> Vec<String> {
    vec![
        format!("--memory-low={}", scalar(limits.memory_low_bytes)),
        format!("--memory-soft={}", scalar(limits.memory_soft_cap_bytes)),
        format!("--memory-hard={}", scalar(limits.memory_hard_cap_bytes)),
        format!("--max-pids={}", scalar(limits.max_pids)),
    ]
}

/// Why a runtime resource update failed.
#[derive(Debug)]
pub enum ResourceUpdateError {
    Invalid(ResourceLimitError),
    Unsupported,
    Io(std::io::Error),
    Helper(String),
    /// The platform leaf still had live members or otherwise could not be
    /// removed after the bounded finalization sweep.
    CleanupIncomplete,
}

impl fmt::Display for ResourceUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => write!(f, "invalid resource update: {error}"),
            Self::Unsupported => f.write_str("this placement has no resource-control surface"),
            Self::Io(error) => write!(f, "resource control I/O failed: {error}"),
            Self::Helper(error) => write!(f, "resource control helper failed: {error}"),
            Self::CleanupIncomplete => f.write_str("resource control cleanup did not complete"),
        }
    }
}

impl std::error::Error for ResourceUpdateError {}

/// Opaque runtime control surface for one confined child. The concrete
/// mechanism is platform-owned: a Darwin guard control file, a Linux cgroup
/// leaf, or a named Windows Job Object mediated by `orditela-winbox`.
#[derive(Debug)]
pub struct MemoryControl {
    kind: MemoryControlKind,
}

#[derive(Debug)]
pub(crate) enum MemoryControlKind {
    #[cfg(target_os = "macos")]
    Darwin { guard_pid: u32 },
    #[cfg(target_os = "linux")]
    Linux {
        cgroup_path: PathBuf,
        events: std::sync::Mutex<(CgroupMemoryEvents, Option<ResourceBudgetReason>)>,
    },
    #[cfg(windows)]
    Windows {
        winbox: PathBuf,
        owner_pid: u32,
        no_children: bool,
    },
}

impl MemoryControl {
    #[cfg(target_os = "macos")]
    pub(crate) fn darwin(guard_pid: u32) -> Self {
        Self {
            kind: MemoryControlKind::Darwin { guard_pid },
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn linux(cgroup_path: PathBuf) -> Self {
        Self {
            kind: MemoryControlKind::Linux {
                cgroup_path,
                events: std::sync::Mutex::new((CgroupMemoryEvents::default(), None)),
            },
        }
    }

    #[cfg(windows)]
    pub(crate) fn windows(winbox: PathBuf, owner_pid: u32, no_children: bool) -> Self {
        Self {
            kind: MemoryControlKind::Windows {
                winbox,
                owner_pid,
                no_children,
            },
        }
    }

    pub(crate) fn update(&self, limits: ResourceLimits) -> Result<(), ResourceUpdateError> {
        limits.validate().map_err(ResourceUpdateError::Invalid)?;
        match &self.kind {
            #[cfg(target_os = "macos")]
            MemoryControlKind::Darwin { guard_pid } => {
                if limits.memory_low_bytes.is_some() || limits.swap_max_bytes.is_some() {
                    return Err(ResourceUpdateError::Invalid(
                        ResourceLimitError::UnsupportedDimension(
                            "memory_low_bytes and swap_max_bytes are not enforceable on Darwin",
                        ),
                    ));
                }
                write_atomic(
                    &darwin_control_path(*guard_pid),
                    limits.control_record().as_bytes(),
                )
            }
            #[cfg(target_os = "linux")]
            MemoryControlKind::Linux { cgroup_path, .. } => {
                for (file, value) in linux_cgroup_writes(limits) {
                    std::fs::write(cgroup_path.join(file), format!("{value}\n"))
                        .map_err(ResourceUpdateError::Io)?;
                }
                Ok(())
            }
            #[cfg(windows)]
            MemoryControlKind::Windows {
                winbox,
                owner_pid,
                no_children,
            } => {
                let args = windows_job_control_args(*owner_pid, limits, *no_children)
                    .map_err(ResourceUpdateError::Invalid)?;
                let output = std::process::Command::new(winbox)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(ResourceUpdateError::Io)?;
                if output.status.success() {
                    Ok(())
                } else {
                    Err(ResourceUpdateError::Helper(
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    ))
                }
            }
        }
    }

    /// Read the control-plane scalar memory measurement for this process tree.
    /// The measurement path is platform-owned and never shares a stream with
    /// workload stdout/stderr.
    pub(crate) fn measure(&self) -> Result<TreeMemoryMeasurement, ResourceUpdateError> {
        match &self.kind {
            #[cfg(target_os = "macos")]
            MemoryControlKind::Darwin { guard_pid } => {
                let path = darwin_status_path(*guard_pid);
                let text = std::fs::read_to_string(&path).map_err(ResourceUpdateError::Io)?;
                let measurement = parse_tree_memory_measurement(&text).ok_or_else(|| {
                    ResourceUpdateError::Helper("malformed Darwin guard memory status".to_owned())
                })?;
                if measurement.exceeded.is_some() {
                    // The terminal measurement is a single-consumer receipt.
                    // Removing it after consumption prevents stale evidence
                    // from being attributed to a later guard pid reuse.
                    let _ = std::fs::remove_file(&path);
                }
                Ok(measurement)
            }
            #[cfg(target_os = "linux")]
            MemoryControlKind::Linux {
                cgroup_path,
                events,
            } => {
                let resident_bytes = std::fs::read_to_string(cgroup_path.join("memory.current"))
                    .map_err(ResourceUpdateError::Io)?
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| {
                        ResourceUpdateError::Helper("malformed cgroup memory.current".to_owned())
                    })?;
                let process_count = std::fs::read_to_string(cgroup_path.join("cgroup.procs"))
                    .map_err(ResourceUpdateError::Io)?
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .count() as u64;
                let event_text = std::fs::read_to_string(cgroup_path.join("memory.events"))
                    .map_err(ResourceUpdateError::Io)?;
                let current = parse_cgroup_memory_events(&event_text).ok_or_else(|| {
                    ResourceUpdateError::Helper("malformed cgroup memory.events".to_owned())
                })?;
                let mut state = events.lock().map_err(|_| {
                    ResourceUpdateError::Helper("cgroup memory-event state is poisoned".to_owned())
                })?;
                let delta = current.delta_since(state.0);
                state.0 = current;
                if state.1.is_none() && (delta.oom_kill > 0 || delta.oom_group_kill > 0) {
                    state.1 = Some(if delta.oom > 0 || delta.oom_group_kill > 0 {
                        ResourceBudgetReason::HardCapExceeded
                    } else {
                        ResourceBudgetReason::HostOomKilled
                    });
                }
                Ok(TreeMemoryMeasurement {
                    resident_bytes,
                    process_count,
                    effective_soft_cap_bytes: None,
                    effective_hard_cap_bytes: None,
                    exceeded: state.1,
                })
            }
            #[cfg(windows)]
            MemoryControlKind::Windows {
                winbox, owner_pid, ..
            } => {
                let output = std::process::Command::new(winbox)
                    .args(windows_job_query_args(*owner_pid))
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(ResourceUpdateError::Io)?;
                if !output.status.success() {
                    return Err(ResourceUpdateError::Helper(
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    ));
                }
                let text = String::from_utf8_lossy(&output.stdout);
                let mut resident_bytes = None;
                for line in text.lines() {
                    if let Some(value) = line.strip_prefix("job_memory_current_bytes=") {
                        resident_bytes = value.parse::<u64>().ok();
                    }
                }
                let resident_bytes = resident_bytes.ok_or_else(|| {
                    ResourceUpdateError::Helper(
                        "winbox job query omitted job_memory_current_bytes".to_owned(),
                    )
                })?;
                Ok(TreeMemoryMeasurement {
                    resident_bytes,
                    process_count: 0,
                    effective_soft_cap_bytes: None,
                    effective_hard_cap_bytes: None,
                    exceeded: None,
                })
            }
        }
    }

    /// Apply one memory-pressure action to the process tree. Platform
    /// enforcement remains fail-closed for eviction; yield/freezer support is
    /// platform-dependent and reports `Unsupported` where the OS surface has
    /// no job-wide hold operation.
    pub(crate) fn apply_pressure_action(
        &self,
        action: MemoryTreePressureAction,
    ) -> Result<(), ResourceUpdateError> {
        match &self.kind {
            #[cfg(target_os = "macos")]
            MemoryControlKind::Darwin { guard_pid } => write_atomic(
                &darwin_action_path(*guard_pid),
                action.as_token().as_bytes(),
            ),
            #[cfg(target_os = "linux")]
            MemoryControlKind::Linux { cgroup_path, .. } => match action {
                MemoryTreePressureAction::Resume => {
                    std::fs::write(cgroup_path.join("cgroup.freeze"), "0\n")
                        .map_err(ResourceUpdateError::Io)
                }
                MemoryTreePressureAction::YieldForMemory => {
                    std::fs::write(cgroup_path.join("cgroup.freeze"), "1\n")
                        .map_err(ResourceUpdateError::Io)
                }
                MemoryTreePressureAction::EvictTree => {
                    std::fs::write(cgroup_path.join("cgroup.kill"), "1\n")
                        .map_err(ResourceUpdateError::Io)
                }
            },
            #[cfg(windows)]
            MemoryControlKind::Windows {
                winbox, owner_pid, ..
            } => match action {
                MemoryTreePressureAction::Resume => Ok(()),
                MemoryTreePressureAction::YieldForMemory => Err(ResourceUpdateError::Unsupported),
                MemoryTreePressureAction::EvictTree => {
                    let output = std::process::Command::new(winbox)
                        .args(windows_job_terminate_args(*owner_pid))
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(ResourceUpdateError::Io)?;
                    if output.status.success() {
                        Ok(())
                    } else {
                        Err(ResourceUpdateError::Helper(
                            String::from_utf8_lossy(&output.stderr).into_owned(),
                        ))
                    }
                }
            },
        }
    }

    /// Terminate any remaining tree members and release the platform-owned
    /// leaf after the root process has exited. Only Linux needs explicit
    /// finalization: Darwin's guard sweeps its process tree itself, and the
    /// Windows winbox job closes with `KILL_ON_JOB_CLOSE`.
    pub(crate) fn finalize(&self) -> Result<(), ResourceUpdateError> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            MemoryControlKind::Linux { cgroup_path, .. } => finalize_linux_cgroup(cgroup_path),
            #[cfg(target_os = "macos")]
            MemoryControlKind::Darwin { .. } => Ok(()),
            #[cfg(windows)]
            MemoryControlKind::Windows { .. } => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
fn finalize_linux_cgroup(cgroup_path: &PathBuf) -> Result<(), ResourceUpdateError> {
    if !cgroup_path.exists() {
        return Ok(());
    }
    // `cgroup.kill` is the atomic cgroup-v2 tree operation: it covers every
    // descendant that remained in the leaf even after reparenting. A missing
    // leaf is already finalized; every other control failure is propagated.
    match std::fs::write(
        cgroup_path.join("cgroup.kill"),
        "1
",
    ) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !cgroup_path.exists() => {
            return Ok(());
        }
        Err(error) => return Err(ResourceUpdateError::Io(error)),
    }
    // SIGKILL delivery and zombie teardown are asynchronous, but cleanup is a
    // bounded control operation rather than an indefinite wait behind a
    // survivor. One hundred ten-millisecond kernel observations give reparented
    // descendants their reaping turn; a still-populated leaf after that sweep
    // is reported as incomplete instead of being mistaken for success.
    for _ in 0..100 {
        match std::fs::read_to_string(cgroup_path.join("cgroup.procs")) {
            Ok(processes) => {
                if processes.lines().all(|line| line.trim().is_empty()) {
                    return match std::fs::remove_dir(cgroup_path) {
                        Ok(()) => Ok(()),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(ResourceUpdateError::Io(error)),
                    };
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !cgroup_path.exists() => {
                return Ok(());
            }
            Err(error) => return Err(ResourceUpdateError::Io(error)),
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Err(ResourceUpdateError::CleanupIncomplete)
}

#[cfg(target_os = "macos")]
fn write_atomic(path: &PathBuf, bytes: &[u8]) -> Result<(), ResourceUpdateError> {
    let temporary = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    std::fs::write(&temporary, bytes).map_err(ResourceUpdateError::Io)?;
    std::fs::rename(&temporary, path).map_err(ResourceUpdateError::Io)
}

/// The Darwin guard control path for the guard process id.
pub fn darwin_control_path(guard_pid: u32) -> PathBuf {
    std::env::temp_dir().join(format!("orditela-darwin-guard-{guard_pid}.control"))
}

/// The Darwin guard scalar memory-status path for the guard process id.
pub fn darwin_status_path(guard_pid: u32) -> PathBuf {
    std::env::temp_dir().join(format!("orditela-darwin-guard-{guard_pid}.status"))
}

/// The Darwin guard pressure-action command path for the guard process id.
pub fn darwin_action_path(guard_pid: u32) -> PathBuf {
    std::env::temp_dir().join(format!("orditela-darwin-guard-{guard_pid}.action"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_memory_events_preserve_host_and_leaf_oom_distinction() {
        let local = parse_cgroup_memory_events(
            "low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\noom_group_kill 0\n",
        )
        .unwrap();
        assert_eq!(local.oom_kill, 1);
        assert_eq!(local.oom, 1);
        let external = parse_cgroup_memory_events(
            "low 0\nhigh 0\nmax 0\noom 0\noom_kill 1\noom_group_kill 0\n",
        )
        .unwrap();
        assert_eq!(external.oom_kill, 1);
        assert_eq!(external.oom, 0);
        let delta = local.delta_since(CgroupMemoryEvents::default());
        assert_eq!(delta.oom_kill, 1);
        assert_eq!(delta.oom, 1);
        assert!(parse_cgroup_memory_events("oom 3\n").is_none());
    }
}
