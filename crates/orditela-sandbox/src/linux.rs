//! The Linux confinement adapter: a per-placement confiner launched
//! through the `orditela-zygote` helper binary. The zygote is the
//! pre-thread specialization point — it enters fresh user/mount/network
//! namespaces, maps the caller to an unprivileged root, installs a
//! Landlock read-only-root ruleset (writable only at the domain root
//! and `/dev/null`) and a seccomp-bpf deny filter for the declared
//! dimensions, then `execve`s the target in place so every specialized
//! or third-party image gets an independent ASLR layout. Before any
//! placement is admitted the helper is exercised by a real `--probe`
//! run that reports exactly which primitives the running kernel
//! enforces; a dimension the probe cannot prove refuses the start.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::{
    Adapter, Domain, HostMemoryPressure, HostMemoryProbe, HostMemoryStatus, Isolation,
    MemoryControl, Refusal, linux_cgroup_path, linux_resource_args,
};

/// The primitives `orditela-zygote --probe` verified on this kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Primitives {
    /// User namespace creation and uid/gid mapping succeeded.
    userns: bool,
    /// Mount namespace and private propagation remount succeeded.
    mountns: bool,
    /// Network namespace creation (loopback-only, no ambient egress).
    netns: bool,
    /// A Landlock ruleset restricted filesystem access for real.
    landlock: bool,
    /// A seccomp-bpf filter was installed and rejected a syscall.
    seccomp: bool,
    /// A cgroup v2 leaf accepted memory/pids controller writes.
    cgroup: bool,
}

impl Primitives {
    fn parse(text: &str) -> Self {
        let mut probe = Self::default();
        for line in text.lines() {
            match line.trim() {
                "userns=ok" => probe.userns = true,
                "mountns=ok" => probe.mountns = true,
                "netns=ok" => probe.netns = true,
                "landlock=ok" => probe.landlock = true,
                "seccomp=ok" => probe.seccomp = true,
                "cgroup=ok" => probe.cgroup = true,
                _ => {}
            }
        }
        probe
    }
}

/// The Linux adapter over the `orditela-zygote` confiner binary.
pub struct Linux {
    zygote: PathBuf,
}

impl Linux {
    /// The platform adapter over the discovered `orditela-zygote`
    /// helper: `ORDITELA_ZYGOTE` wins, then a sibling of the running
    /// executable, then `PATH`. Absent helper is a refusal, never a
    /// degraded spawn.
    pub fn detect() -> Result<Self, Refusal> {
        if let Some(path) = std::env::var_os("ORDITELA_ZYGOTE").map(PathBuf::from) {
            return Self::at(path).usable();
        }
        if let Ok(exe) = std::env::current_exe() {
            let sibling = exe.with_file_name("orditela-zygote");
            if sibling.is_file() {
                return Self::at(sibling).usable();
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                let candidate = dir.join("orditela-zygote");
                if candidate.is_file() {
                    return Self::at(candidate).usable();
                }
            }
        }
        Err(Refusal::Unavailable)
    }

    /// An adapter over an explicit confiner binary; `enforces`
    /// re-probes it before every placement.
    pub fn at(zygote: impl Into<PathBuf>) -> Self {
        Self {
            zygote: zygote.into(),
        }
    }

    fn usable(self) -> Result<Self, Refusal> {
        if self.zygote.is_file() {
            Ok(self)
        } else {
            Err(Refusal::Unavailable)
        }
    }

    /// The confiner argv enforcing `spec` over `domain` before
    /// `program` execs in place. Kept as a public constructor so the
    /// probe and tests exercise the exact placement the adapter
    /// builds.
    pub fn confiner_args(spec: Isolation, domain: &Domain, command: &Command) -> Vec<String> {
        let mut args = vec![format!(
            "--isolation={}{}{}{}",
            flag(spec.fs_scoped),
            flag(spec.net_deny),
            flag(spec.no_children),
            flag(spec.scrub_env),
        )];
        if spec.resources.requires_enforcement() {
            args.push(format!("--cgroup-root={}", cgroup_root().display()));
            args.extend(linux_resource_args(spec.resources));
        }
        if let Some(root) = domain.writable_root() {
            args.push("--root".to_owned());
            args.push(root.to_string_lossy().into_owned());
        }
        args.push("--".to_owned());
        args.push(command.get_program().to_string_lossy().into_owned());
        args.extend(
            command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned()),
        );
        args
    }

    /// The cgroup leaf path this adapter derives for a confined process.
    pub fn cgroup_path(&self, child_id: u32) -> PathBuf {
        linux_cgroup_path(cgroup_root(), child_id)
    }

    /// Read the leaf's current memory usage from the real cgroup v2 file.
    pub fn memory_current_bytes(&self, child_id: u32) -> Result<u64, Refusal> {
        std::fs::read_to_string(self.cgroup_path(child_id).join("memory.current"))
            .map_err(|_| Refusal::Unavailable)?
            .trim()
            .parse::<u64>()
            .map_err(|_| Refusal::Unavailable)
    }

    /// Read the leaf's memory PSI line (`memory.pressure`).
    pub fn memory_pressure(&self, child_id: u32) -> Result<String, Refusal> {
        std::fs::read_to_string(self.cgroup_path(child_id).join("memory.pressure"))
            .map_err(|_| Refusal::Unavailable)
    }

    /// Atomically kill every process in the leaf through cgroup v2
    /// `cgroup.kill`, including grandchildren that re-parented but stayed in
    /// the cgroup.
    pub fn evict_process_tree(&self, child_id: u32) -> Result<(), Refusal> {
        std::fs::write(self.cgroup_path(child_id).join("cgroup.kill"), "1\n")
            .map_err(|_| Refusal::Unavailable)
    }

    /// Run `zygote --probe` and report the primitives the kernel
    /// actually enforced inside the probe's throwaway context.
    fn probe(&self) -> Result<Primitives, Refusal> {
        let output = Command::new(&self.zygote)
            .arg("--probe")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| Refusal::Unavailable)?;
        if !output.status.success() {
            return Err(Refusal::Unavailable);
        }
        String::from_utf8(output.stdout)
            .map(|text| Primitives::parse(&text))
            .map_err(|_| Refusal::Unavailable)
    }
}

fn cgroup_root() -> PathBuf {
    std::env::var_os("ORDITELA_CGROUP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup"))
}

fn flag(bit: bool) -> &'static str {
    if bit { "1" } else { "0" }
}

impl HostMemoryProbe for Linux {
    fn host_memory_status(&self) -> Result<HostMemoryStatus, Refusal> {
        let text = std::fs::read_to_string("/proc/meminfo").map_err(|_| Refusal::Unavailable)?;
        let mut total = None;
        let mut available = None;
        let mut swap_total = None;
        let mut swap_free = None;
        for line in text.lines() {
            let value = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
                .map(|v| v * 1024);
            if line.starts_with("MemTotal:") {
                total = value;
            } else if line.starts_with("MemAvailable:") {
                available = value;
            } else if line.starts_with("SwapTotal:") {
                swap_total = value;
            } else if line.starts_with("SwapFree:") {
                swap_free = value;
            }
        }
        let (Some(physical_total_bytes), Some(available_bytes), Some(swap_total), Some(swap_free)) =
            (total, available, swap_total, swap_free)
        else {
            return Err(Refusal::Unavailable);
        };
        let used_ratio = physical_total_bytes.saturating_sub(available_bytes) as f64
            / physical_total_bytes.max(1) as f64;
        let pressure = if used_ratio >= 0.95 {
            HostMemoryPressure::Critical
        } else if used_ratio >= 0.85 {
            HostMemoryPressure::Elevated
        } else {
            HostMemoryPressure::Normal
        };
        Ok(HostMemoryStatus {
            physical_total_bytes,
            swap_used_bytes: swap_total.saturating_sub(swap_free),
            pressure,
        })
    }
}

impl Adapter for Linux {
    /// Prove, against the live kernel via the probe, that every
    /// declared dimension will hold: filesystem scope needs user+mount
    /// namespaces and Landlock, network denial needs user+network
    /// namespaces (plus the seccomp socket deny), child-process denial
    /// needs seccomp, and environment scrubbing is enforced by this
    /// adapter's own custody. Any unproven dimension refuses the
    /// placement — there is no partial confinement.
    fn enforces(&self, spec: Isolation, domain: &Domain) -> Result<(), Refusal> {
        let probe = self.probe()?;
        spec.resources.validate().map_err(Refusal::ResourceLimits)?;
        if spec.resources.requires_enforcement() && !probe.cgroup {
            return Err(Refusal::Dimension("memory_cap"));
        }
        if spec.fs_scoped {
            if !probe.userns || !probe.mountns {
                return Err(Refusal::Dimension("fs"));
            }
            if !probe.landlock {
                return Err(Refusal::Dimension("fs"));
            }
        }
        if spec.net_deny && !(probe.userns && probe.netns && probe.seccomp) {
            return Err(Refusal::Dimension("net"));
        }
        if spec.no_children && !probe.seccomp {
            return Err(Refusal::Dimension("child_proc"));
        }
        let _ = domain;
        Ok(())
    }

    fn wrap(&self, spec: Isolation, domain: &Domain, command: &Command) -> Command {
        let mut confined = Command::new(&self.zygote);
        confined.args(Self::confiner_args(spec, domain, command));
        if spec.scrub_env {
            confined.env_clear();
        }
        for (key, value) in domain.env() {
            confined.env(key, value);
        }
        confined
    }

    fn memory_control(&self, spec: Isolation, child_id: u32) -> Option<MemoryControl> {
        spec.resources
            .requires_enforcement()
            .then(|| MemoryControl::linux(self.cgroup_path(child_id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ResourceLimits;

    #[test]
    fn probe_parser_requires_cgroup_v2_fact() {
        let probe = Primitives::parse("cgroup=ok\nuserns=ok\nseccomp=ok\n");
        assert!(probe.cgroup);
        assert!(probe.userns);
        assert!(!Primitives::parse("userns=ok\n").cgroup);
    }

    #[test]
    fn confiner_args_carry_complete_cgroup_resource_contract() {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_low_bytes: Some(16),
                memory_soft_cap_bytes: Some(64),
                memory_hard_cap_bytes: Some(128),
                swap_max_bytes: Some(32),
                max_pids: Some(4),
            },
            ..Isolation::default()
        };
        let args = Linux::confiner_args(spec, &Domain::read_only(), &Command::new("/bin/true"));
        assert!(args.iter().any(|arg| arg.starts_with("--cgroup-root=")));
        for expected in [
            "--memory-low=16",
            "--memory-soft=64",
            "--memory-hard=128",
            "--swap-max=32",
            "--max-pids=4",
        ] {
            assert!(args.iter().any(|arg| arg == expected), "missing {expected}");
        }
    }

    #[test]
    fn memory_cap_fails_closed_without_a_working_zygote_probe() {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_hard_cap_bytes: Some(128),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        assert_eq!(
            Linux::at("/nonexistent/orditela-zygote")
                .enforces(spec, &Domain::read_only())
                .unwrap_err(),
            Refusal::Unavailable
        );
    }
}
