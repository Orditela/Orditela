//! The Windows confinement adapter: a per-placement confiner launched
//! through the `orditela-winbox` helper binary. The winbox is the
//! specialization point — it derives a deterministic `AppContainer`
//! SID for the domain, grants that SID the writable root through an
//! inheritable DACL entry, creates a `Job Object` with
//! `KILL_ON_JOB_CLOSE` (and `ACTIVE_PROCESS` = 1 when children are
//! denied), spawns the target suspended with the
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` attribute, assigns it
//! to the job before resume, and forwards its exit code. Before any
//! placement is admitted the helper is exercised by a real `--probe`
//! run that confines copies of itself and reports which primitives the
//! OS actually enforced; a dimension the probe cannot prove refuses
//! the start.
#![cfg(windows)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::{
    Adapter, Domain, HostMemoryProbe, HostMemoryStatus, Isolation, MemoryControl, Refusal,
    ResourceLimitError, parse_host_memory_status, windows_job_owner_arg, windows_resource_args,
};

/// The primitives `orditela-winbox --probe` verified on this host.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Primitives {
    /// Job Object creation, limit set, assignment and resume worked.
    job: bool,
    /// A derived AppContainer SID produced a running confined child.
    appcontainer: bool,
    /// A confined child was denied outside the granted root and
    /// granted inside it.
    fs: bool,
    /// A capability-less AppContainer child could not reach even a
    /// same-host loopback listener.
    net: bool,
    /// A child inside `ACTIVE_PROCESS` = 1 could not spawn.
    children: bool,
    /// A Job Object accepted and reported a job-wide memory limit.
    job_memory: bool,
}

impl Primitives {
    fn parse(text: &str) -> Self {
        let mut probe = Self::default();
        for line in text.lines() {
            match line.trim() {
                "job=ok" => probe.job = true,
                "appcontainer=ok" => probe.appcontainer = true,
                "fs=ok" => probe.fs = true,
                "net=ok" => probe.net = true,
                "children=ok" => probe.children = true,
                "job_memory=ok" => probe.job_memory = true,
                _ => {}
            }
        }
        probe
    }
}

/// The Windows adapter over the `orditela-winbox` confiner binary.
pub struct AppContainer {
    winbox: PathBuf,
}

impl AppContainer {
    /// The platform adapter over the discovered `orditela-winbox`
    /// helper: `ORDITELA_WINBOX` wins, then a sibling of the running
    /// executable, then `PATH`. An absent helper is a refusal, never a
    /// degraded spawn.
    pub fn detect() -> Result<Self, Refusal> {
        if let Some(path) = std::env::var_os("ORDITELA_WINBOX").map(PathBuf::from) {
            return Self::at(path).usable();
        }
        if let Ok(exe) = std::env::current_exe() {
            for name in ["orditela-winbox.exe", "orditela-winbox"] {
                let sibling = exe.with_file_name(name);
                if sibling.is_file() {
                    return Self::at(sibling).usable();
                }
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for name in ["orditela-winbox.exe", "orditela-winbox"] {
                    let candidate = dir.join(name);
                    if candidate.is_file() {
                        return Self::at(candidate).usable();
                    }
                }
            }
        }
        Err(Refusal::Unavailable)
    }

    /// An adapter over an explicit confiner binary; `enforces`
    /// re-probes it before every placement.
    pub fn at(winbox: impl Into<PathBuf>) -> Self {
        Self {
            winbox: winbox.into(),
        }
    }

    fn usable(self) -> Result<Self, Refusal> {
        if self.winbox.is_file() {
            Ok(self)
        } else {
            Err(Refusal::Unavailable)
        }
    }

    /// The confiner argv enforcing `spec` over `domain` before
    /// `program` runs. Kept as a public constructor so the probe and
    /// tests exercise the exact placement the adapter builds.
    pub fn confiner_args(spec: Isolation, domain: &Domain, command: &Command) -> Vec<String> {
        Self::confiner_args_with_resource_owner(spec, domain, command, None)
    }

    /// The confiner argv whose runtime resource state is bound to an
    /// external owner identity when one is supplied.
    pub fn confiner_args_with_resource_owner(
        spec: Isolation,
        domain: &Domain,
        command: &Command,
        resource_owner_pid: Option<u32>,
    ) -> Vec<String> {
        let mut args = vec![format!(
            "--isolation={}{}{}{}",
            flag(spec.fs_scoped),
            flag(spec.net_deny),
            flag(spec.no_children),
            flag(spec.scrub_env),
        )];
        if spec.resources.requires_enforcement() {
            args.extend(windows_resource_args(spec.resources));
        }
        if let Some(owner_pid) = resource_owner_pid {
            args.push(windows_job_owner_arg(owner_pid));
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

    fn wrap_with_owner(
        &self,
        spec: Isolation,
        domain: &Domain,
        command: &Command,
        resource_owner_pid: Option<u32>,
    ) -> Command {
        let mut confined = if spec.fs_scoped
            || spec.net_deny
            || spec.no_children
            || spec.resources.requires_enforcement()
        {
            let mut confined = Command::new(&self.winbox);
            confined.args(Self::confiner_args_with_resource_owner(
                spec,
                domain,
                command,
                resource_owner_pid,
            ));
            confined
        } else {
            // Nothing but the environment needs enforcement — apply
            // custody directly to the command copy.
            let mut confined = Command::new(command.get_program());
            confined.args(command.get_args());
            confined
        };
        if spec.scrub_env {
            confined.env_clear();
        }
        for (key, value) in domain.env() {
            confined.env(key, value);
        }
        confined
    }

    /// Run `winbox --probe` and report the primitives the OS actually
    /// enforced inside the probe's confined copies.
    fn probe(&self) -> Result<Primitives, Refusal> {
        let output = Command::new(&self.winbox)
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

fn flag(bit: bool) -> &'static str {
    if bit { "1" } else { "0" }
}

impl HostMemoryProbe for AppContainer {
    fn host_memory_status(&self) -> Result<HostMemoryStatus, Refusal> {
        let output = Command::new(&self.winbox)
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

impl Adapter for AppContainer {
    /// Prove, against the live OS via the probe, that every declared
    /// dimension will hold: filesystem scope needs the AppContainer
    /// token plus the deny-outside/grant-inside proof, network denial
    /// needs the capability-less AppContainer connect failure, child
    /// denial needs the Job Object limit, and environment scrubbing is
    /// enforced by this adapter's own custody. Any unproven dimension
    /// refuses the placement — there is no partial confinement.
    fn enforces(&self, spec: Isolation, domain: &Domain) -> Result<(), Refusal> {
        spec.resources.validate().map_err(Refusal::ResourceLimits)?;
        if spec.resources.memory_low_bytes.is_some() || spec.resources.swap_max_bytes.is_some() {
            return Err(Refusal::ResourceLimits(
                ResourceLimitError::UnsupportedDimension(
                    "memory_low_bytes and swap_max_bytes are not enforceable through a Windows Job Object",
                ),
            ));
        }
        if !(spec.fs_scoped
            || spec.net_deny
            || spec.no_children
            || spec.resources.requires_enforcement())
        {
            // Environment scrubbing alone is enforced by custody in
            // `wrap`; no kernel primitive is required.
            return Ok(());
        }
        let probe = self.probe()?;
        if !probe.job {
            return Err(Refusal::Unavailable);
        }
        if spec.fs_scoped && !(probe.appcontainer && probe.fs) {
            return Err(Refusal::Dimension("fs"));
        }
        if spec.net_deny && !(probe.appcontainer && probe.net) {
            return Err(Refusal::Dimension("net"));
        }
        if spec.no_children && !probe.children {
            return Err(Refusal::Dimension("child_proc"));
        }
        if spec.resources.requires_enforcement() {
            if (spec.resources.memory_soft_cap_bytes.is_some()
                || spec.resources.memory_hard_cap_bytes.is_some())
                && !probe.job_memory
            {
                return Err(Refusal::Dimension("memory_cap"));
            }
            if spec.resources.max_pids.is_some() && !probe.job {
                return Err(Refusal::Dimension("max_pids"));
            }
        }
        let _ = domain;
        Ok(())
    }

    fn wrap(&self, spec: Isolation, domain: &Domain, command: &Command) -> Command {
        self.wrap_with_owner(spec, domain, command, None)
    }

    fn wrap_with_resource_owner(
        &self,
        spec: Isolation,
        domain: &Domain,
        command: &Command,
        resource_owner_pid: u32,
    ) -> Command {
        self.wrap_with_owner(spec, domain, command, Some(resource_owner_pid))
    }

    fn memory_control(&self, spec: Isolation, child_id: u32) -> Option<MemoryControl> {
        spec.resources
            .requires_enforcement()
            .then(|| MemoryControl::windows(self.winbox.clone(), child_id, spec.no_children))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ResourceLimits;

    #[test]
    fn probe_parser_requires_job_memory_fact() {
        let probe = Primitives::parse("job=ok\njob_memory=ok\nchildren=ok\n");
        assert!(probe.job);
        assert!(probe.job_memory);
        assert!(!Primitives::parse("job=ok\n").job_memory);
    }

    #[test]
    fn confiner_args_carry_complete_job_resource_contract() {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_soft_cap_bytes: Some(64),
                memory_hard_cap_bytes: Some(128),
                max_pids: Some(4),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        let args = AppContainer::confiner_args(spec, &Domain::read_only(), &Command::new("true"));
        for expected in ["--memory-soft=64", "--memory-hard=128", "--max-pids=4"] {
            assert!(args.iter().any(|arg| arg == expected), "missing {expected}");
        }
        assert!(!args.iter().any(|arg| arg.starts_with("--job-owner-pid=")));

        let owned = AppContainer::confiner_args_with_resource_owner(
            spec,
            &Domain::read_only(),
            &Command::new("true"),
            Some(4242),
        );
        assert!(owned.iter().any(|arg| arg == "--job-owner-pid=4242"));
    }

    #[test]
    fn memory_cap_fails_closed_without_a_working_winbox_probe() {
        let spec = Isolation {
            resources: ResourceLimits {
                memory_hard_cap_bytes: Some(128),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        assert_eq!(
            AppContainer::at("/nonexistent/orditela-winbox")
                .enforces(spec, &Domain::read_only())
                .unwrap_err(),
            Refusal::Unavailable
        );
    }

    #[test]
    fn windows_refuses_linux_only_memory_dimensions() {
        let spec = Isolation {
            resources: ResourceLimits {
                swap_max_bytes: Some(128),
                ..ResourceLimits::NONE
            },
            ..Isolation::default()
        };
        assert!(matches!(
            AppContainer::at("/nonexistent/orditela-winbox").enforces(spec, &Domain::read_only()),
            Err(Refusal::ResourceLimits(
                ResourceLimitError::UnsupportedDimension(_)
            ))
        ));
    }
}
