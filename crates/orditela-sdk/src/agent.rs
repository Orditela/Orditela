//! Host-owned handoff validation over a single, supervised A4AA session.

mod context;
mod native;

use a4aa::{AdapterError, AgentEvent, SessionRequest, TurnRequest};
use serde_json::{Value, json};
use std::{future::Future, io, path::Path};
use tokio::sync::mpsc;

pub use context::query;

pub struct Launch {
    pub binding: Value,
    turn: context::Turn,
    native: native::Native,
    request: SessionRequest,
    _directory: tempfile::TempDir,
}

fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing_agent_field".into())
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn prepare(work: &Value, action_id: &str, workspace: &Path) -> Result<Launch, String> {
    if work["allowHostEnvironment"] != true {
        return Err("host_environment_not_authorized".into());
    }
    let turn = context::Turn::new(work, action_id, workspace)?;
    // Some providers key native history by project directory. Recreate the
    // same empty directory at resume, never reuse a preexisting directory.
    let name = format!("orditela-turn-{}", required(&turn.binding, "directoryKey")?);
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder
        .prefix(&name)
        .rand_bytes(0)
        .tempdir()
        .map_err(|_| "snapshot_unavailable")?;
    let (native, request) = native::Native::new(&turn, directory.path())?;
    Ok(Launch {
        binding: turn.binding.clone(),
        turn,
        native,
        request,
        _directory: directory,
    })
}

fn failure(error: AdapterError) -> io::Result<Result<Value, String>> {
    if error.uncertain_effect
        || matches!(
            error.code,
            "agent_process_terminate_failed"
                | "agent_process_wait_failed"
                | "agent_process_interrupt_failed"
        )
    {
        Err(io::Error::other("agent_outcome_unknown"))
    } else {
        Ok(Err(error.code.to_owned()))
    }
}

pub struct Cleanup {
    session: a4aa::AgentSession,
    _directory: tempfile::TempDir,
}

impl Cleanup {
    /// The original session is the only authority for confirming its cleanup.
    pub async fn confirm(&self) -> bool {
        self.session.close().await.is_ok()
    }
}

pub struct TurnReport {
    pub outcome: io::Result<Result<Value, String>>,
    pub cleanup: Option<Cleanup>,
}

impl TurnReport {
    fn unopened(outcome: io::Result<Result<Value, String>>) -> Self {
        Self {
            outcome,
            cleanup: None,
        }
    }
}

impl Launch {
    /// The adapter owns a driver independent of its waiting future. Neither
    /// a cancellation notification nor a close error replaces its outcome.
    pub async fn run(
        self,
        access: &crate::coordination::Authority,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(Value),
    ) -> TurnReport {
        let Self {
            binding,
            mut turn,
            mut native,
            request,
            _directory,
        } = self;
        if binding != turn.binding {
            return TurnReport::unopened(Ok(Err("agent_binding_changed".into())));
        }
        if access.launch(&binding).is_err() {
            return TurnReport::unopened(Ok(Err("revoked_before_launch".into())));
        }
        let (sender, mut events) = mpsc::unbounded_channel();
        tokio::pin!(stop);
        tokio::select! {
            biased;
            _ = &mut stop => return TurnReport::unopened(Ok(Err("revoked_before_launch".into()))),
            () = std::future::ready(()) => {}
        }
        let (opened, interrupted) = {
            let open = native.adapter.open_session(request, sender);
            tokio::pin!(open);
            tokio::select! {
                biased;
                _=&mut stop => (open.await,true),
                result=&mut open => (result,false),
            }
        };
        let session = match opened {
            Ok(session) => session,
            Err(error) => return TurnReport::unopened(failure(error)),
        };
        let (outcome, closed) = if let Err(error) = native.check_open(&turn, session.session_id()) {
            (Ok(Err(error)), session.close().await.is_ok())
        } else if interrupted || access.launch(&binding).is_err() {
            (
                Ok(Err("revoked_before_launch".into())),
                session.close().await.is_ok(),
            )
        } else {
            progress(json!({"kind":"adapter_ready"}));
            let request = TurnRequest {
                text: std::mem::take(&mut turn.prompt),
                model: Some(native.model.clone()),
                effort: None,
            };
            let pending = session.prompt(request);
            tokio::pin!(pending);
            let (terminal, cancelled, closed) = loop {
                tokio::select! {
                    biased;
                    _=&mut stop=>{
                        let cancel=session.cancel().await;
                        // Close first, so an unpolled prompt cannot start
                        // after the stop. An already spawned driver retains
                        // its own terminal result even when close fails.
                        let closed=session.close().await.is_ok();
                        break (pending.await,cancel.is_ok(),closed)
                    }
                    result=&mut pending=>{
                        progress(json!({"kind":"terminal_observed"}));
                        break (result,false,session.close().await.is_ok())
                    },
                    Some(event)=events.recv()=>observe(&mut native,event,&mut progress),
                }
            };
            while let Ok(event) = events.try_recv() {
                observe(&mut native, event, &mut progress);
            }
            let outcome = match terminal {
                Err(error) => failure(error),
                Ok(outcome)
                    if cancelled
                        && matches!(outcome.stop_reason.as_str(), "cancelled" | "interrupted") =>
                {
                    Ok(Err("agent_stopped".into()))
                }
                Ok(outcome)
                    if !outcome.truncated
                        && outcome.exit_code.is_none_or(|code| code == 0)
                        && matches!(outcome.stop_reason.as_str(), "end_turn" | "completed") =>
                {
                    native
                        .confirm(&turn, session.session_id())
                        .map_err(io::Error::other)
                        .map(|model| turn.receipt(session.session_id(), model, &outcome.text))
                }
                Ok(_) => Err(io::Error::other("agent_outcome_unknown")),
            };
            (outcome, closed)
        };
        if matches!(outcome, Ok(Ok(_))) {
            progress(json!({"kind":"agent_response_verified"}));
        }
        TurnReport {
            outcome,
            cleanup: (!closed).then_some(Cleanup {
                session,
                _directory,
            }),
        }
    }
}

fn observe(native: &mut native::Native, event: AgentEvent, progress: &mut impl FnMut(Value)) {
    match event {
        AgentEvent::Raw { raw } => native.observe(&raw),
        AgentEvent::ToolCall { .. } | AgentEvent::Truncated => native.reject(),
        AgentEvent::MessageChunk { .. } => progress(json!({"kind":"agent_response"})),
        _ => {}
    }
}
