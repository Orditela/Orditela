//! `orditela-sdk`: the application-facing SDK over `orditela-shell`.
//! A derivative application declares a [`CapManifest`] and mounts
//! named custom effect handlers against the kinds it is permitted;
//! the SDK assembles the manifest's handler stack and drives each
//! `perform` through it. The same contract backs the `orditela-bridge`
//! executable non-Rust SDKs (Go, Dart, TypeScript) speak to.
#![forbid(unsafe_code)]

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod agent;
pub mod capability;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod coordination;
pub mod runtime;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod work;

#[cfg(any(unix, windows))]
use std::path::Path;
use std::sync::Arc;

use orditela_core::{
    ContinuationToken, Disposition, Effect, EffectHandler, EffectKind, Next, Perform, Receipt,
    WakeCondition, YieldReason,
};
#[cfg(any(unix, windows))]
use orditela_shell::AdpServer;
use orditela_shell::{CapManifest, MemSuspension, Session, Shared};

/// The adjudicated answer a mounted handler returns for one perform.
/// It maps onto the kernel's [`Disposition`] without exposing the
/// middleware chain — a mount is a terminal executor, not a filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Answer {
    /// The handler fulfilled the effect; these bytes are the receipt
    /// outcome.
    Settle(Vec<u8>),
    /// The handler refused the effect before any external dispatch.
    Deny,
    /// The handler suspended the effect on a wake condition, with the
    /// bounded continuation bytes to persist (at most 4 KiB).
    Yield(YieldReason, WakeCondition, Vec<u8>),
}

/// Why `App::perform` itself could not return a [`Disposition`].
#[derive(Debug)]
pub enum Fault<E> {
    /// No mounted handler's kind mask covers the perform's kind.
    Route,
    /// The mounted handler or the suspension port failed.
    Handler(E),
}

impl<E: std::fmt::Display> std::fmt::Display for Fault<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Route => f.write_str("no mounted handler covers this effect kind"),
            Fault::Handler(error) => write!(f, "{error}"),
        }
    }
}

impl<E: std::fmt::Display + std::fmt::Debug> std::error::Error for Fault<E> {}

/// The dispatch signature a mount wraps: perform in, answer out.
pub type Dispatch<E> = dyn FnMut(&Perform<Vec<u8>>) -> Result<Answer, E> + Send;

/// A mounted custom handler: a manifest-permitted name, the effect
/// kinds it serves, and the terminal executor invoked per perform.
pub struct Mount<E: 'static> {
    name: String,
    mask: u64,
    dispatch: Box<Dispatch<E>>,
}

/// The wire tag of an [`EffectKind`] — stable across SDK languages.
pub fn kind_tag(kind: EffectKind) -> &'static str {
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

/// The inverse of [`kind_tag`].
pub fn kind_from_tag(tag: &str) -> Option<EffectKind> {
    match tag {
        "call-model" => Some(EffectKind::CallModel),
        "call-tool" => Some(EffectKind::CallTool),
        "read-workspace" => Some(EffectKind::ReadWorkspace),
        "write-artifact" => Some(EffectKind::WriteArtifact),
        "request-approval" => Some(EffectKind::RequestApproval),
        "spawn-frame" => Some(EffectKind::SpawnFrame),
        "emit-metric" => Some(EffectKind::EmitMetric),
        _ => None,
    }
}

/// The wire tag of a [`YieldReason`].
pub fn reason_tag(reason: YieldReason) -> &'static str {
    match reason {
        YieldReason::Approval => "approval",
        YieldReason::Quota => "quota",
        YieldReason::Artifact => "artifact",
        YieldReason::Deadline => "deadline",
    }
}

/// One mounted handler as a stack terminal: translates the mount's
/// [`Answer`] into the kernel [`Disposition`] and never calls `next`.
struct Terminal<'a, E: 'static> {
    dispatch: &'a mut Dispatch<E>,
}

impl<E: 'static> EffectHandler<Vec<u8>, Vec<u8>> for Terminal<'_, E> {
    type Error = E;

    fn handle(
        &mut self,
        perform: &Perform<Vec<u8>>,
        _next: Next<'_, Vec<u8>, Vec<u8>, Self::Error>,
    ) -> Result<Disposition<Vec<u8>>, Self::Error> {
        match (self.dispatch)(perform)? {
            Answer::Settle(outcome) => Ok(Disposition::Dispatched(Effect::Settled(Receipt {
                id: perform.id.clone(),
                outcome,
            }))),
            Answer::Deny => Ok(Disposition::Denied),
            Answer::Yield(reason, wake, continuation) => {
                match ContinuationToken::new(continuation) {
                    Some(token) => Ok(Disposition::Yielded(reason, wake, token)),
                    None => Ok(Disposition::Denied),
                }
            }
        }
    }
}

/// A running application handle: one admitted manifest's session plus
/// the custom handlers it mounted. Rust embeds this directly; other
/// languages reach the same contract through `orditela-bridge`.
pub struct App<E: 'static> {
    session: Session,
    suspensions: MemSuspension<E>,
    mounts: Vec<Mount<E>>,
    #[cfg(any(unix, windows))]
    adp: Option<AdpServer>,
}

impl<E: 'static> App<E> {
    /// Admit `manifest` and build the session it permits.
    pub fn admit(manifest: CapManifest, capacity: usize) -> Self {
        App {
            session: Session::admit(manifest, capacity),
            suspensions: MemSuspension::default(),
            mounts: Vec::new(),
            #[cfg(any(unix, windows))]
            adp: None,
        }
    }

    /// Mount a custom handler under `name` for the effect kinds set in
    /// `mask`. The mount is refused — nothing changes — unless the
    /// manifest explicitly permits `name`.
    pub fn mount(
        &mut self,
        name: &str,
        mask: u64,
        dispatch: impl FnMut(&Perform<Vec<u8>>) -> Result<Answer, E> + Send + 'static,
    ) -> Result<(), MountRefusal> {
        if !self.session.manifest().handler_allowed(name) {
            return Err(MountRefusal::NotPermitted);
        }
        if mask == 0 {
            return Err(MountRefusal::EmptyMask);
        }
        self.mounts.push(Mount {
            name: name.to_owned(),
            mask,
            dispatch: Box::new(dispatch),
        });
        Ok(())
    }

    /// Perform `kind` against `payload` for `run`/`attempt`: the call
    /// travels trace & redaction → Steer → the manifest ceiling → the
    /// routed mount as terminal executor.
    pub fn perform(
        &mut self,
        run: i64,
        attempt: i64,
        kind: EffectKind,
        payload: Vec<u8>,
    ) -> Result<Disposition<Vec<u8>>, Fault<E>> {
        let index = self
            .mounts
            .iter()
            .position(|mount| mount.mask & kind.bit() != 0)
            .ok_or(Fault::Route)?;
        let mount = &mut self.mounts[index];
        let mut terminal = Terminal {
            dispatch: &mut mount.dispatch,
        };
        self.session
            .perform(
                &orditela_shell::Request {
                    run,
                    attempt,
                    kind,
                    payload,
                },
                &mut [],
                &mut terminal,
                &mut self.suspensions,
            )
            .map_err(Fault::Handler)
    }

    /// Start the ADP inspection endpoint at `path` — a Unix socket on
    /// POSIX, the `\\.\pipe\` endpoint of that name on Windows.
    #[cfg(any(unix, windows))]
    pub fn adp(&mut self, path: &Path) -> std::io::Result<()> {
        self.adp = Some(AdpServer::start(path, self.session.shared())?);
        Ok(())
    }

    /// The mounted handlers as `(name, kind-mask)` pairs, in mount
    /// order — the app's effective dispatch table.
    pub fn mounts(&self) -> Vec<(&str, u64)> {
        self.mounts
            .iter()
            .map(|mount| (mount.name.as_str(), mount.mask))
            .collect()
    }

    /// The session's shared inspection state (ADP/trace surface).
    pub fn shared(&self) -> Arc<Shared> {
        self.session.shared()
    }

    /// The admitted manifest.
    pub fn manifest(&self) -> &CapManifest {
        self.session.manifest()
    }
}

/// Why `App::mount` refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MountRefusal {
    /// The manifest does not permit this handler name.
    NotPermitted,
    /// The mount covers no effect kinds.
    EmptyMask,
}

impl std::fmt::Display for MountRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MountRefusal::NotPermitted => "the manifest does not permit this handler",
            MountRefusal::EmptyMask => "the mount covers no effect kinds",
        })
    }
}

impl std::error::Error for MountRefusal {}
