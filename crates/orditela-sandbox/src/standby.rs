//! The sterile standby pool: preheated workers that hold zero
//! credentials, zero workspace mounts and zero user state, blocked on a
//! single specialization descriptor. Specialization is one-way — the
//! manifest installs the OS sandbox profile and `exec`s the confined
//! command in place — so a specialized process permanently leaves the
//! pool, is destroyed when the workload ends, and is never recycled
//! across isolation domains.
use std::collections::VecDeque;
use std::io::{self, Write};
use std::process::{Child, Command, ExitStatus, Stdio};

use crate::{
    Adapter, Domain, Isolation, MemoryControl, Refusal, ResourceLimits, ResourceUpdateError,
    absolutize, manifest,
};

/// A pool of sterile standby workers. Sterile here means the helper is
/// spawned with an empty environment and no arguments; its only input is
/// the specialization manifest delivered on stdin.
pub struct Standby {
    sterile: VecDeque<Child>,
}

/// A specialized worker: the pool slot crossed the barrier, carries the
/// domain's manifest, and is destroyed — never recycled — when the
/// workload ends or this handle drops.
pub struct Worker {
    child: Child,
    control: Option<MemoryControl>,
}

impl Worker {
    /// The specialized process id, for identity assertions.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Borrow the specialized child for output plumbing.
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Replace the complete resource-limit set at runtime. The control
    /// surface was proven before the specialization manifest crossed the
    /// one-way barrier, so an absent surface is a typed unsupported error.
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

    /// Wait for the specialized workload to end. The process exits on
    /// its own; nothing here infers cancellation from that exit.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }
}

impl Drop for Worker {
    /// Destruction, not recycling: a dropped specialized worker is
    /// killed and reaped — the pool never gets it back.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Standby {
    /// Preheat `count` sterile workers by spawning `helper` (the
    /// `orditela-standby` binary) with an empty environment and a piped
    /// specialization channel on stdin. A partial spawn rolls back what
    /// was created — a drained or absent pool refuses rather than
    /// degrading specialization.
    pub fn spawn(count: usize, helper: &mut Command) -> Result<Self, Refusal> {
        let mut sterile = VecDeque::with_capacity(count);
        for _ in 0..count {
            let spawned = helper
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn();
            match spawned {
                Ok(child) => sterile.push_back(child),
                Err(_error) => {
                    for mut orphan in sterile {
                        let _ = orphan.kill();
                        let _ = orphan.wait();
                    }
                    return Err(Refusal::Spawn);
                }
            }
        }
        Ok(Standby { sterile })
    }

    /// The sterile workers still waiting for their manifest.
    pub fn len(&self) -> usize {
        self.sterile.len()
    }

    /// `true` once every sterile worker has crossed the barrier.
    pub fn is_empty(&self) -> bool {
        self.sterile.is_empty()
    }

    /// Permanently specialize one sterile worker for `domain`: verify
    /// the platform can actually enforce `spec` before any manifest is
    /// written (fail closed), then hand the worker its manifest and seal
    /// the channel. The worker `exec`s into the confined command; if the
    /// manifest cannot be delivered the tainted worker is destroyed —
    /// never returned to the pool.
    pub fn specialize(
        &mut self,
        adapter: &impl Adapter,
        spec: Isolation,
        domain: &Domain,
        command: &Command,
    ) -> Result<Worker, Refusal> {
        // Adjudicate before touching the sterile worker: a refusal leaves
        // the pool untouched and still sterile.
        adapter.enforces(spec, domain)?;
        if spec.resources.requires_enforcement() && adapter.memory_control(spec, 0).is_none() {
            return Err(Refusal::Dimension("memory_cap"));
        }
        // Resolve to an absolute path: the specialized process inherits a
        // scrubbed environment where PATH lookup cannot be trusted.
        let program = absolutize(command).ok_or(Refusal::Spawn)?;
        let mut resolved = Command::new(program);
        resolved.args(command.get_args());
        let mut child = self.sterile.pop_front().ok_or(Refusal::Drained)?;
        let deliver = child
            .stdin
            .as_mut()
            .map(|stdin| stdin.write_all(manifest::encode(spec, domain, &resolved).as_bytes()));
        match deliver {
            Some(Ok(())) => {
                drop(child.stdin.take()); // seal: the manifest is complete
                let control = spec
                    .resources
                    .requires_enforcement()
                    .then(|| adapter.memory_control(spec, child.id()))
                    .flatten();
                Ok(Worker { child, control })
            }
            Some(Err(_)) | None => {
                let _ = child.kill();
                let _ = child.wait();
                Err(Refusal::Spawn)
            }
        }
    }
}
