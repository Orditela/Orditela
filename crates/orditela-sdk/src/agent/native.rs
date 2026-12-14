use super::{context::Turn, identifier, required};
use a4aa::{Adapter, Direction, NativeResumeIdentity, Observer, ProviderId, SessionRequest};
use serde_json::Value;
use std::{
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

struct Identity {
    session: String,
    model: String,
}

#[derive(Default)]
struct Evidence {
    identity: OnceLock<Identity>,
    rejected: AtomicBool,
}

impl Evidence {
    fn bind(&self, session: &Value, model: &Value) {
        if let (Some(session), Some(model)) = (session.as_str(), model.as_str())
            && identifier(session)
            && identifier(model)
            && self
                .identity
                .set(Identity {
                    session: session.into(),
                    model: model.into(),
                })
                .is_ok()
        {
            return;
        }
        self.rejected.store(true, Ordering::Release);
    }
}

// On resume A4AA can expose the requested identifier before the provider
// confirms it. Check the actual negotiated identity, not the request echo.
impl Observer for Evidence {
    fn record(&self, source: &'static str, direction: Direction, bytes: &[u8]) {
        if source != "rpc" || direction != Direction::Received {
            return;
        }
        let Ok(event) = serde_json::from_slice::<Value>(bytes) else {
            self.rejected.store(true, Ordering::Release);
            return;
        };
        let reply = &event["result"];
        if reply["thread"]["id"].is_string() {
            if reply["sandbox"]["type"] != "readOnly"
                || reply["approvalPolicy"] != "never"
                || reply["sandbox"]["networkAccess"] == true
                || reply["serviceTier"] == "fast"
            {
                self.rejected.store(true, Ordering::Release);
            }
            self.bind(&reply["thread"]["id"], &reply["model"]);
        }
        if event["method"] == "model/rerouted"
            || (event.get("method").is_some() && event.get("id").is_some())
        {
            self.rejected.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Native {
    pub adapter: Adapter,
    pub model: String,
    evidence: Arc<Evidence>,
    cli: bool,
    terminal: bool,
}

impl Native {
    pub fn new(turn: &Turn, cwd: &Path) -> Result<(Self, SessionRequest), String> {
        let provider = ProviderId::parse(required(&turn.binding, "agent")?).map_err(|e| e.code)?;
        let model = required(&turn.binding, "model")?;
        if !identifier(model) || model.to_ascii_lowercase().contains("fast") {
            return Err("invalid_model".into());
        }
        let mut request = SessionRequest {
            cwd: Some(cwd.to_owned()),
            ..Default::default()
        };
        if let Some(id) = &turn.resume {
            let identity =
                NativeResumeIdentity::new(provider.clone(), id.as_str()).map_err(|e| e.code)?;
            request.resume = Some(
                identity
                    .binding_for_adapter(&provider)
                    .ok_or("native_session_mismatch")?
                    .to_owned(),
            );
        }
        let cli = provider.as_str() == "claude";
        let mut spec = match provider.as_str() {
            "claude" => a4aa_claude::card().spec_inheriting_host_env(),
            "codex" => a4aa_codex::card().spec_inheriting_host_env(),
            _ => return Err("unsupported_agent".into()),
        };
        if cli {
            // Safe mode keeps native account access. Restricted mode can hide
            // the existing OAuth source. The tool set is explicitly empty.
            spec.command.args.extend(
                [
                    "--safe-mode",
                    "--strict-mcp-config",
                    "--tools",
                    "",
                    "--permission-prompts",
                    "none",
                    "--disable-slash-commands",
                    "--settings",
                    r#"{"fastMode":false}"#,
                ]
                .map(str::to_owned),
            );
        } else {
            for setting in [
                "sandbox_mode=\"read-only\"",
                "approval_policy=\"never\"",
                "mcp_servers={}",
                "web_search=\"disabled\"",
                "project_doc_max_bytes=0",
                "features.memories=false",
                "features.skills=false",
                "features.plugins=false",
                "features.shell_tool=false",
                "features.unified_exec=false",
                "features.multi_agent=false",
                "features.apps=false",
                "features.hooks=false",
                "features.fast_mode=false",
            ] {
                spec.command.args.extend(["-c".into(), setting.into()]);
            }
            spec.command
                .args
                .extend(["-c".into(), format!("model=\"{model}\"")]);
            if request.resume.is_none() {
                request.config.permission = Some("read-only".into());
            }
        }
        let evidence = Arc::new(Evidence::default());
        let adapter = Adapter::new(spec).observer(Some(evidence.clone()));
        let caps = adapter.capabilities();
        if adapter.id() != provider.as_str()
            || !caps.streaming
            || !caps.cancellation
            || !caps.session_resume
        {
            return Err("native_capability_unavailable".into());
        }
        Ok((
            Self {
                adapter,
                model: model.to_owned(),
                evidence,
                cli,
                terminal: false,
            },
            request,
        ))
    }

    pub fn check_open(&self, turn: &Turn, id: &str) -> Result<(), String> {
        if !self.cli {
            self.confirm(turn, id)?;
        }
        Ok(())
    }

    pub fn reject(&self) {
        self.evidence.rejected.store(true, Ordering::Release);
    }

    pub fn observe(&mut self, event: &Value) {
        if !self.cli {
            return;
        }
        match event["type"].as_str() {
            Some("system") if event["subtype"] == "init" => {
                if !["tools", "mcp_servers", "skills", "plugins"]
                    .iter()
                    .all(|field| event[*field].as_array().is_some_and(Vec::is_empty))
                    || event["fast_mode_state"] == "on"
                {
                    self.reject();
                }
                self.evidence.bind(&event["session_id"], &event["model"]);
            }
            Some("assistant") => {
                if !self
                    .evidence
                    .identity
                    .get()
                    .is_some_and(|id| event["message"]["model"] == id.model)
                    || event["message"]["content"]
                        .as_array()
                        .is_some_and(|entries| {
                            entries.iter().any(|entry| entry["type"] == "tool_use")
                        })
                {
                    self.reject();
                }
            }
            Some("result") => {
                self.terminal = event["is_error"] == false
                    && event["subtype"] == "success"
                    && self
                        .evidence
                        .identity
                        .get()
                        .is_some_and(|id| event["session_id"] == id.session);
            }
            _ => {}
        }
    }

    pub fn confirm(&self, turn: &Turn, id: &str) -> Result<&str, String> {
        let actual = self
            .evidence
            .identity
            .get()
            .ok_or("missing_native_identity")?;
        if self.evidence.rejected.load(Ordering::Acquire) || self.cli && !self.terminal {
            return Err("native_policy_unconfirmed".into());
        }
        if id != actual.session || turn.resume.as_ref().is_some_and(|s| s != id) {
            return Err("native_session_mismatch".into());
        }
        if self.model != actual.model {
            return Err("native_model_mismatch".into());
        }
        Ok(&actual.model)
    }
}
