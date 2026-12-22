//! OS confinement adapters and per-participant isolation domains.
//!
//! A placement declares the isolation it requires ([`Isolation`]) and the
//! domain it runs inside ([`Domain`]). The adapter must prove — before
//! any child exists — that every declared dimension will hold; a
//! placement that cannot honor its declared isolation is refused through
//! [`Refusal`], never downgraded to an observed or merely logged spawn.
//! A writable domain has exactly one participant owner ([`Registry`]):
//! two participants of one project with different authority never share
//! a writable domain or its credential environment.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};

#[cfg(target_os = "linux")]
mod linux;
#[doc(hidden)]
pub mod manifest;
mod memory;
mod standby;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
pub use linux::Linux;
pub use memory::{
    HostMemoryPressure, HostMemoryProbe, HostMemoryStatus, MemoryControl, MemoryTreePressureAction,
    ResourceBudgetExceeded, ResourceBudgetReason, ResourceEvent, ResourceLimitError,
    ResourceLimits, ResourceThrottle, ResourceUpdateError, TreeMemoryMeasurement,
    darwin_action_path, darwin_control_path, darwin_guard_args, darwin_status_path,
    encode_host_memory_status, encode_resource_event, encode_tree_memory_measurement,
    extract_resource_budget_exceeded, linux_cgroup_path, linux_cgroup_writes, linux_resource_args,
    parse_host_memory_status, parse_resource_event, parse_tree_memory_measurement,
    windows_job_control_args, windows_job_memory_limit, windows_job_name, windows_job_owner_arg,
    windows_job_query_args, windows_job_terminate_args, windows_resource_args,
};
pub use standby::{Standby, Worker};
#[cfg(windows)]
pub use windows::AppContainer;

/// The isolation dimensions a placement declares it requires. Every
/// dimension set here must be truly enforced by the adapter before the
/// child starts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Isolation {
    /// Filesystem writes are confined to the domain's writable root;
    /// every other path is read-only or denied outright.
    pub fs_scoped: bool,
    /// All network access is denied.
    pub net_deny: bool,
    /// The confined process may not fork or spawn children of its own.
    pub no_children: bool,
    /// The child's environment is scrubbed to the domain's explicit map
    /// — no ambient credential or host variable crosses into the child.
    pub scrub_env: bool,
    /// Resource budgets declared for the whole subordinate process tree.
    /// Any declared dimension the adapter cannot enforce refuses placement.
    pub resources: ResourceLimits,
}

impl Isolation {
    /// Every isolation dimension required.
    pub fn strict() -> Self {
        Self {
            fs_scoped: true,
            net_deny: true,
            no_children: true,
            scrub_env: true,
            resources: ResourceLimits::NONE,
        }
    }
}

/// Why a placement was refused. A refusal always happens before any
/// child starts; there is no degraded spawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No adapter on this OS can enforce the required isolation.
    Unsupported,
    /// The confinement primitive is absent or rejected the generated
    /// profile before the child could start.
    Unavailable,
    /// The adapter cannot enforce one declared isolation dimension.
    Dimension(&'static str),
    /// The domain's writable root does not exist, is not a directory, or
    /// its canonical path is not representable in a confinement profile.
    Domain,
    /// The writable domain is already owned by another participant.
    SharedDomain,
    /// The confined child could not be spawned.
    Spawn,
    /// The standby pool is drained; a specialized worker never returns.
    Drained,
    /// The declared resource limits are invalid or cannot be enforced here.
    ResourceLimits(ResourceLimitError),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::Unsupported => "this OS cannot enforce the declared isolation",
            Refusal::Unavailable => "the confinement primitive is absent or refused the profile",
            Refusal::Dimension(_) => "a declared isolation dimension cannot be enforced",
            Refusal::Domain => "the domain's writable root is not usable",
            Refusal::SharedDomain => "the writable domain is owned by another participant",
            Refusal::Spawn => "the confined child could not be spawned",
            Refusal::Drained => "the standby pool is drained",
            Refusal::ResourceLimits(_) => "the declared resource limits cannot be enforced",
        })
    }
}

impl std::error::Error for Refusal {}

/// One participant's isolation domain: its only writable root plus the
/// exact credential environment the confined child may see. A read-only
/// domain holds no writable root and shares no writer's credentials.
#[derive(Clone, Debug)]
pub struct Domain {
    writable_root: Option<PathBuf>,
    env: BTreeMap<String, String>,
}

impl Domain {
    /// A writable domain rooted at `root`. The path must already exist
    /// as a directory; it is canonicalized so confinement always sees
    /// real paths, never symlink aliases.
    pub fn writable(
        root: impl AsRef<Path>,
        env: BTreeMap<String, String>,
    ) -> Result<Self, Refusal> {
        let canonical = std::fs::canonicalize(root.as_ref()).map_err(|_| Refusal::Domain)?;
        if !canonical.is_dir() {
            return Err(Refusal::Domain);
        }
        // A confinement profile cannot express a path carrying a quote.
        match canonical.to_str() {
            Some(path) if !path.contains('"') => {}
            _ => return Err(Refusal::Domain),
        }
        Ok(Self {
            writable_root: Some(canonical),
            env,
        })
    }

    /// A read-only domain: nothing writable, no credential environment.
    pub fn read_only() -> Self {
        Self {
            writable_root: None,
            env: BTreeMap::new(),
        }
    }

    /// The domain's sole writable root, if it is a writable domain.
    pub fn writable_root(&self) -> Option<&Path> {
        self.writable_root.as_deref()
    }

    /// The exact environment the confined child may see.
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }
}

/// Live writable-domain claims. A writable domain has exactly one
/// participant owner for its whole life; a participant of the same
/// project with different authority is refused a share, and a released
/// claim is never reassigned to a different participant.
#[derive(Default)]
pub struct Registry {
    owners: BTreeMap<String, Claim>,
}

enum Claim {
    Live(String),
    Released(String),
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Claim writable domain `key` for `participant`. A claim by any
    /// other participant — even under the same principal or project —
    /// is [`Refusal::SharedDomain`] while the domain has ever been
    /// owned; the owning participant re-claiming receives a fresh
    /// domain handle over its root.
    pub fn claim(
        &mut self,
        key: &str,
        participant: &str,
        root: impl AsRef<Path>,
        env: BTreeMap<String, String>,
    ) -> Result<Domain, Refusal> {
        match self.owners.get(key) {
            Some(Claim::Live(owner)) | Some(Claim::Released(owner)) if owner != participant => {
                return Err(Refusal::SharedDomain);
            }
            Some(_) => {}
            None => {
                self.owners
                    .insert(key.to_owned(), Claim::Live(participant.to_owned()));
            }
        }
        Domain::writable(root, env)
    }

    /// Destroy `participant`'s claim on `key`. Returns `false` when the
    /// domain is not live-owned by that participant. A released key is
    /// never reassigned to a different participant.
    pub fn release(&mut self, key: &str, participant: &str) -> bool {
        match self.owners.get(key) {
            Some(Claim::Live(owner)) if owner == participant => {
                self.owners
                    .insert(key.to_owned(), Claim::Released(participant.to_owned()));
                true
            }
            _ => false,
        }
    }
}

/// An OS confinement adapter. `enforces` proves before any child starts
/// that every declared dimension of `spec` will hold for `domain`;
/// `wrap` produces the confined command a caller may spawn directly or
/// compose into a driver launcher.
pub trait Adapter {
    /// Prove this adapter can enforce `spec` for `domain` right now.
    /// Any dimension it cannot honor refuses the placement.
    fn enforces(&self, spec: Isolation, domain: &Domain) -> Result<(), Refusal>;

    /// Wrap `command` so it starts confined under `domain`. When
    /// [`Isolation::scrub_env`] is declared the environment is replaced
    /// by the domain's explicit map — nothing ambient crosses.
    fn wrap(&self, spec: Isolation, domain: &Domain, command: &Command) -> Command;

    /// Wrap `command` with the stable process identity that owns runtime
    /// resource control. Platforms with in-place `exec` already use that
    /// identity; platforms with a nested helper may bind control state to it.
    fn wrap_with_resource_owner(
        &self,
        spec: Isolation,
        domain: &Domain,
        command: &Command,
        resource_owner_pid: u32,
    ) -> Command {
        let _ = resource_owner_pid;
        self.wrap(spec, domain, command)
    }

    /// Return the runtime resource-control surface for a spawned child.
    /// Adapters that accept resource enforcement must implement this; the
    /// default `None` is correct only for placements without resources.
    fn memory_control(&self, _spec: Isolation, _child_id: u32) -> Option<MemoryControl> {
        None
    }
}

/// The macOS Seatbelt adapter: a deny-default `sandbox-exec` profile
/// carrying exactly the declared dimensions. Before any placement is
/// admitted the exact profile is compile-probed against the real binary
/// — a primitive that is absent or rejects the profile refuses the
/// start rather than degrading to an unconfined spawn.
pub struct Seatbelt {
    binary: PathBuf,
    guard: Option<PathBuf>,
}

impl Seatbelt {
    /// The platform adapter over `/usr/bin/sandbox-exec`, or a refusal
    /// when the primitive is absent.
    pub fn detect() -> Result<Self, Refusal> {
        Self::at("/usr/bin/sandbox-exec").usable()
    }

    /// An adapter over an explicit confinement binary; `enforces`
    /// re-verifies it before every placement.
    pub fn at(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            guard: detect_darwin_guard(),
        }
    }

    /// Use an explicit Darwin resource-guard helper. This constructor is
    /// primarily for tests and staged installations; production detection
    /// uses an executable sibling, then `PATH`.
    pub fn with_guard(mut self, guard: impl Into<PathBuf>) -> Self {
        self.guard = Some(guard.into());
        self
    }

    fn usable(self) -> Result<Self, Refusal> {
        if self.binary.is_file() {
            Ok(self)
        } else {
            Err(Refusal::Unavailable)
        }
    }

    /// The deny-default Seatbelt profile enforcing `spec` over `domain`.
    /// Reads stay open (a confined worker must load its code); writes are
    /// confined to `/dev/null` and — for a writable domain — its
    /// canonical root; network and child processes exist only when the
    /// caller did not declare them denied.
    pub fn profile(spec: Isolation, domain: &Domain) -> String {
        let mut profile = String::from(
            "(version 1)(deny default)\
             (allow mach*)(allow sysctl*)(allow ipc*)(allow signal)\
             (allow file-read*)",
        );
        match (spec.fs_scoped, domain.writable_root()) {
            (true, Some(root)) => {
                let root = root.to_str().unwrap_or_default();
                profile.push_str(&format!(
                    "(allow file-write* (literal \"/dev/null\")(subpath \"{root}\"))"
                ));
            }
            (true, None) => {
                profile.push_str("(allow file-write* (literal \"/dev/null\"))");
            }
            (false, _) => profile.push_str("(allow file-write*)"),
        }
        if spec.no_children {
            // `process-exec` admits this process's own exec; fork and
            // spawn stay denied by the default.
            profile.push_str("(allow process-exec)");
        } else {
            profile.push_str("(allow process*)");
        }
        if !spec.net_deny {
            profile.push_str("(allow network*)");
        }
        profile
    }
}

fn detect_darwin_guard() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("orditela-darwin-guard");
        if sibling.is_file() {
            return Some(sibling);
        }
        // Cargo integration-test executables live in target/<profile>/deps
        // while helper binaries live one directory above them.
        if let Some(parent) = exe.parent().and_then(|deps| deps.parent()) {
            let sibling = parent.join("orditela-darwin-guard");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("orditela-darwin-guard");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

impl Seatbelt {
    fn probe_guard(&self) -> Result<(), Refusal> {
        let guard = self.guard.as_ref().ok_or(Refusal::Unavailable)?;
        let output = Command::new(guard)
            .arg("--probe")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| Refusal::Unavailable)?;
        if !output.status.success() {
            return Err(Refusal::Unavailable);
        }
        let text = String::from_utf8(output.stdout).map_err(|_| Refusal::Unavailable)?;
        for primitive in ["rusage", "process_tree", "host_memory"] {
            if !text
                .lines()
                .any(|line| line.trim() == format!("{primitive}=ok"))
            {
                return Err(Refusal::Unavailable);
            }
        }
        Ok(())
    }
}

impl Adapter for Seatbelt {
    /// Verify the binary exists and compile-probe the exact profile this
    /// placement would run under. Seatbelt enforces every declared
    /// dimension or refuses — there is no partial confinement.
    fn enforces(&self, spec: Isolation, domain: &Domain) -> Result<(), Refusal> {
        spec.resources.validate().map_err(Refusal::ResourceLimits)?;
        if spec.resources.requires_enforcement() {
            if spec.resources.memory_low_bytes.is_some() || spec.resources.swap_max_bytes.is_some()
            {
                return Err(Refusal::ResourceLimits(
                    ResourceLimitError::UnsupportedDimension(
                        "memory_low_bytes and swap_max_bytes are not enforceable on Darwin",
                    ),
                ));
            }
            self.probe_guard()?;
        }
        if !self.binary.is_file() {
            return Err(Refusal::Unavailable);
        }
        let status = Command::new(&self.binary)
            .arg("-p")
            .arg(Self::profile(spec, domain))
            .arg("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match status {
            Ok(exit) if exit.success() => Ok(()),
            _ => Err(Refusal::Unavailable),
        }
    }

    fn wrap(&self, spec: Isolation, domain: &Domain, command: &Command) -> Command {
        let mut seatbelt = Command::new(&self.binary);
        seatbelt
            .arg("-p")
            .arg(Self::profile(spec, domain))
            .arg(command.get_program())
            .args(command.get_args());
        let mut confined = if spec.resources.requires_enforcement() {
            let mut guarded = Command::new(
                self.guard
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("orditela-darwin-guard")),
            );
            guarded.args(darwin_guard_args(spec.resources));
            // The domain's environment is not the supervisor's. Both ends
            // of the control channel must use the supervisor's directory.
            guarded.arg("--control-dir").arg(std::env::temp_dir());
            guarded
                .arg("--")
                .arg(seatbelt.get_program())
                .args(seatbelt.get_args());
            guarded
        } else {
            seatbelt
        };
        if spec.scrub_env {
            confined.env_clear();
        }
        for (key, value) in domain.env() {
            confined.env(key, value);
        }
        confined
    }

    #[cfg(target_os = "macos")]
    fn memory_control(&self, spec: Isolation, child_id: u32) -> Option<MemoryControl> {
        spec.resources
            .requires_enforcement()
            .then(|| MemoryControl::darwin(child_id))
    }
}

#[cfg(target_os = "macos")]
impl HostMemoryProbe for Seatbelt {
    fn host_memory_status(&self) -> Result<HostMemoryStatus, Refusal> {
        let guard = self.guard.as_ref().ok_or(Refusal::Unavailable)?;
        let output = Command::new(guard)
            .arg("--host-memory")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| Refusal::Unavailable)?;
        if !output.status.success() {
            return Err(Refusal::Unavailable);
        }
        let text = String::from_utf8(output.stdout).map_err(|_| Refusal::Unavailable)?;
        parse_host_memory_status(&text).ok_or(Refusal::Unavailable)
    }
}

/// The confinement adapter for this OS, or a refusal when no adapter
/// here can enforce isolation. Placement never falls back to an
/// unconfined spawn.
#[cfg(target_os = "macos")]
pub fn platform() -> Result<Seatbelt, Refusal> {
    Seatbelt::detect()
}

/// The confinement adapter for Linux: the `orditela-zygote` confiner
/// over user/mount/network namespaces, Landlock and seccomp-bpf. Any
/// primitive the running kernel cannot prove refuses the placement.
#[cfg(target_os = "linux")]
pub fn platform() -> Result<Linux, Refusal> {
    Linux::detect()
}

/// The confinement adapter for Windows: the `orditela-winbox` confiner
/// over `AppContainer` token isolation and a `Job Object` limit set.
/// Any primitive the running OS cannot prove refuses the placement.
#[cfg(windows)]
pub fn platform() -> Result<AppContainer, Refusal> {
    AppContainer::detect()
}

/// Platforms with no confinement adapter refuse every placement.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn platform() -> Result<Seatbelt, Refusal> {
    Err(Refusal::Unsupported)
}

/// Resolve `command`'s program to an absolute path a scrubbed
/// environment can still exec.
pub(crate) fn absolutize(command: &Command) -> Option<PathBuf> {
    let program = Path::new(command.get_program());
    if program.is_absolute() {
        return Some(program.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Admit `command` under `domain`, confined by `spec`. The adapter must
/// prove the declared isolation holds, the program must resolve to an
/// absolute path, and only then is the confined child spawned — any
/// earlier failure refuses the start before a child exists.
pub fn place<A: Adapter>(
    adapter: &A,
    spec: Isolation,
    domain: &Domain,
    command: &Command,
) -> Result<Confined, Refusal> {
    spec.resources.validate().map_err(Refusal::ResourceLimits)?;
    adapter.enforces(spec, domain)?;
    if spec.resources.requires_enforcement() && adapter.memory_control(spec, 0).is_none() {
        return Err(Refusal::Dimension("memory_cap"));
    }
    let program = absolutize(command).ok_or(Refusal::Spawn)?;
    let mut target = Command::new(program);
    target.args(command.get_args());
    if let Some(dir) = command.get_current_dir() {
        target.current_dir(dir);
    }
    let mut confined = adapter.wrap(spec, domain, &target);
    confined.stdout(Stdio::piped()).stderr(Stdio::piped());
    confined.spawn().map_err(|_| Refusal::Spawn).map(|child| {
        let control = spec
            .resources
            .requires_enforcement()
            .then(|| adapter.memory_control(spec, child.id()))
            .flatten();
        Confined {
            child,
            control,
            terminal_measurement: None,
            finalized: false,
        }
    })
}

/// A confined child process. It is killed when dropped and is never
/// recycled across isolation domains.
#[derive(Debug)]
pub struct Confined {
    child: Child,
    control: Option<MemoryControl>,
    terminal_measurement: Option<TreeMemoryMeasurement>,
    finalized: bool,
}

impl Confined {
    /// The confined process's OS id.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Take the confined process's piped stderr for live event consumption.
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }

    /// Take the confined process's piped stdout for live event consumption.
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Replace the complete resource-limit set at runtime. Platform control
    /// is fail-closed: an invalid record or unsupported dimension is an error,
    /// never a partially applied best-effort update.
    pub fn update_resource_limits(
        &mut self,
        limits: ResourceLimits,
    ) -> Result<(), ResourceUpdateError> {
        let control = self
            .control
            .as_ref()
            .ok_or(ResourceUpdateError::Unsupported)?;
        control.update(limits)
    }

    /// Read the platform guard's control-plane memory measurement for this
    /// process tree. This sideband never consumes workload stdout/stderr.
    pub fn memory_measurement(&mut self) -> Result<TreeMemoryMeasurement, ResourceUpdateError> {
        if let Some(measurement) = self.terminal_measurement {
            return Ok(measurement);
        }
        let measurement = self
            .control
            .as_ref()
            .ok_or(ResourceUpdateError::Unsupported)?
            .measure()?;
        if measurement.exceeded.is_some() {
            self.terminal_measurement = Some(measurement);
        }
        Ok(measurement)
    }

    /// Apply a memory-pressure control action to the complete process tree.
    pub fn apply_memory_pressure_action(
        &self,
        action: MemoryTreePressureAction,
    ) -> Result<(), ResourceUpdateError> {
        self.control
            .as_ref()
            .ok_or(ResourceUpdateError::Unsupported)?
            .apply_pressure_action(action)
    }

    /// Terminate the complete process tree as a resource-governance action.
    pub fn evict_process_tree(&self) -> Result<(), ResourceUpdateError> {
        self.apply_memory_pressure_action(MemoryTreePressureAction::EvictTree)
    }

    /// Poll whether the confined process has exited without reaping it twice.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.finalize_tree().map_err(std::io::Error::other)?;
        }
        Ok(status)
    }

    /// Wait for the confined process to exit.
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let status = self.child.wait()?;
        self.finalize_tree().map_err(std::io::Error::other)?;
        Ok(status)
    }

    fn finalize_tree(&mut self) -> Result<(), ResourceUpdateError> {
        if self.finalized {
            return Ok(());
        }
        if let Some(control) = &self.control {
            if self.terminal_measurement.is_none()
                && let Ok(measurement) = control.measure()
                && measurement.exceeded.is_some()
            {
                self.terminal_measurement = Some(measurement);
            }
            control.finalize()?;
        }
        self.finalized = true;
        Ok(())
    }

    /// Wait and collect the confined process's piped output.
    pub fn wait_with_output(mut self) -> std::io::Result<Output> {
        use std::io::Read as _;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.child.stdout.take() {
            pipe.read_to_end(&mut stdout)?;
        }
        if let Some(mut pipe) = self.child.stderr.take() {
            pipe.read_to_end(&mut stderr)?;
        }
        let status = self.child.wait()?;
        self.finalize_tree().map_err(std::io::Error::other)?;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    /// Wait and collect output, then extract the guard's structured
    /// resource-budget result when the tree was evicted. Ordinary exits remain
    /// ordinary process output; only a real enforcement event is elevated.
    pub fn wait_with_memory_output(self) -> std::io::Result<MemoryEnforcementOutcome> {
        let output = self.wait_with_output()?;
        if let Some(exceeded) = extract_resource_budget_exceeded(&output.stdout, &output.stderr) {
            Ok(MemoryEnforcementOutcome::ResourceBudgetExceeded { exceeded, output })
        } else {
            Ok(MemoryEnforcementOutcome::Exited(output))
        }
    }
}

/// The memory-enforcement-aware result of a confined process.
#[derive(Debug)]
pub enum MemoryEnforcementOutcome {
    Exited(Output),
    ResourceBudgetExceeded {
        exceeded: ResourceBudgetExceeded,
        output: Output,
    },
}

impl Drop for Confined {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.finalize_tree();
    }
}
