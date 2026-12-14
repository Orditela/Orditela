//! Durable, single-owner transitions for supervised work. The host serializes
//! these changes with process admission and artifact publication.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Component, Path};

pub mod artifact;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use artifact::files::{source, verify_source};
pub use artifact::sha256;

pub fn digest<T: Serialize>(value: &T) -> String {
    sha256(&serde_json::to_vec(value).expect("JSON value"))
}

pub fn action<'a>(work: &'a Value, id: &str) -> Result<&'a Value> {
    let mut matching = work["actions"]
        .as_array()
        .ok_or("invalid_work")?
        .iter()
        .filter(|a| a["id"] == id);
    let found = matching.next().ok_or("unknown_action")?;
    check(matching.next().is_none(), "duplicate_action")?;
    Ok(found)
}

pub fn in_scope(work: &Value, task: &Value, path: &str) -> Result<()> {
    check(
        valid_path(path)
            && [work, task].iter().all(|v| {
                v["scope"]
                    .as_array()
                    .is_some_and(|paths| paths.iter().any(|p| p == path))
            }),
        "outside_scope",
    )
}

pub fn authorized<'a>(work: &'a Value, id: &str) -> Result<&'a Value> {
    let task = action(work, id)?;
    check(
        work["stopped"] == false
            && task["cleanupPending"] != true
            && task["stopCause"].is_null()
            && task["settled"] != true
            && matches!(
                task["state"].as_str(),
                Some("assigned" | "acknowledging" | "acknowledged" | "running" | "proposed")
            )
            && ["epoch", "generation"]
                .iter()
                .all(|k| work[*k].as_u64().is_some() && work[*k] == task[*k]),
        "stale_action",
    )?;
    let paths = task["scope"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("invalid_scope")?;
    for path in paths {
        in_scope(work, task, path.as_str().ok_or("invalid_scope")?)?;
    }
    for dep in task["dependsOn"].as_array().ok_or("invalid_dependencies")? {
        let prev = action(work, dep.as_str().ok_or("invalid_dependency")?)?;
        check(
            prev["cleanupPending"] != true
                && (prev["stopCause"].is_null() || prev["epoch"] != task["epoch"]),
            "dependency_reauthorization_required",
        )?;
        check(
            prev["generation"] == work["generation"]
                && prev["state"] == "completed"
                && prev["receipt"].is_object(),
            "dependency_pending",
        )?;
    }
    Ok(task)
}
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests;

pub type Result<T> = std::result::Result<T, String>;

pub fn check(ok: bool, code: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(code.into()) }
}

pub fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
        .ok_or_else(|| format!("invalid_{key}"))
}

fn strings(value: &Value, key: &str) -> Result<Vec<String>> {
    let result: Vec<String> =
        serde_json::from_value(value[key].clone()).map_err(|_| format!("invalid_{key}"))?;
    check(
        result
            .iter()
            .all(|s| !s.trim().is_empty() && !s.contains('\0'))
            && result.iter().collect::<BTreeSet<_>>().len() == result.len(),
        "invalid_list",
    )?;
    Ok(result)
}

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', '\0', ':'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.'))
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 160
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.:".contains(&c))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assignment {
    pub id: String,
    pub step_id: String,
    pub agent: String,
    pub model: String,
    pub step: String,
    pub scope: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub assignment_rev: u64,
    #[serde(default)]
    pub policy_id: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Assigned,
    Acknowledging,
    Acknowledged,
    Running,
    Proposed,
    Publishing,
    StopRequested,
    Stopped,
    Completed,
    Failed,
    Unknown,
}

impl State {
    pub fn pending(self) -> bool {
        matches!(self, Self::StopRequested | Self::Unknown | Self::Publishing)
    }
    pub fn terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Completed | Self::Failed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    #[serde(flatten)]
    pub task: Assignment,
    pub generation: u64,
    pub epoch: u64,
    pub state: State,
    pub coordinated: bool,
    pub evidence: Vec<Value>,
    pub ack: Option<Value>,
    pub receipt: Option<Value>,
    pub binding: Option<Value>,
    pub proposal: Option<artifact::Proposal>,
    pub reviewed: bool,
    pub run: Option<u64>,
    pub intent: Option<Value>,
    // Older records do not prove the request was unsent.
    #[serde(default)]
    pub before_admission: bool,
    pub grant: Option<Value>,
    #[serde(default)]
    pub execution_grant: Option<Value>,
    #[serde(default)]
    pub execution_settled: bool,
    pub settled: bool,
    #[serde(default)]
    pub cleanup_pending: bool,
    #[serde(default)]
    pub stop_cause: Option<String>,
}

impl Action {
    pub fn reconciliation(&self) -> Option<&'static str> {
        if self.cleanup_pending {
            return Some("cleanup");
        }
        if !self.state.terminal() {
            return None;
        }
        if self.execution_grant.is_some() && !self.execution_settled {
            return Some("settlement");
        }
        if self.settled {
            return None;
        }
        if self.grant.is_some() || (self.execution_grant.is_some() && self.before_admission) {
            return Some("settlement");
        }
        let intent = self.intent.as_ref()?;
        if self.before_admission {
            return None;
        }
        // Only the new admission checkpoint proves no claim could yet be sent.
        if intent["database"].is_string() && intent.get("command").is_none() {
            Some("admission")
        } else {
            Some("claim")
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Work {
    pub work_id: String,
    pub revision: u64,
    pub generation: u64,
    pub epoch: u64,
    pub goal: String,
    pub requirements: Vec<String>,
    pub scope: Vec<String>,
    pub stopped: bool,
    pub history: Vec<Value>,
    pub actions: Vec<Action>,
    pub coordination: Value,
}

impl Work {
    pub fn new(input: &Value) -> Result<Self> {
        let work_id = field(input, "workId")?.to_owned();
        let scope = strings(input, "scope")?;
        check(
            valid_id(&work_id) && !scope.is_empty() && scope.iter().all(|p| valid_path(p)),
            "invalid_work_scope",
        )?;
        let mut work = Self {
            work_id,
            revision: 0,
            generation: 1,
            epoch: 1,
            goal: field(input, "goal")?.to_owned(),
            requirements: strings(input, "requirements")?,
            scope,
            stopped: false,
            history: Vec::new(),
            actions: Vec::new(),
            coordination: json!({}),
        };
        work.event(
            "init",
            json!({"goal":work.goal,"requirements":work.requirements}),
        )?;
        Ok(work)
    }

    pub fn view(&self) -> Result<Value> {
        let mut value = serde_json::to_value(self).map_err(|_| "invalid_work")?;
        for (a, action) in self
            .actions
            .iter()
            .zip(value["actions"].as_array_mut().unwrap())
        {
            let object = action.as_object_mut().unwrap();
            object.insert("reconciliationPending".into(), json!(a.reconciliation()));
            object.remove("grant");
            object.remove("executionGrant");
            object.remove("intent");
            object.remove("beforeAdmission");
            object.remove("binding");
            if let Some(p) = object.get_mut("proposal").and_then(Value::as_object_mut) {
                p.remove("content");
                p.remove("stamp");
                p.remove("staging");
            }
        }
        Ok(value)
    }

    pub fn event(&mut self, kind: &str, mut detail: Value) -> Result<()> {
        self.revision = self.revision.checked_add(1).ok_or("revision_exhausted")?;
        detail["kind"] = json!(kind);
        detail["revision"] = json!(self.revision);
        detail["generation"] = json!(self.generation);
        detail["epoch"] = json!(self.epoch);
        self.history.push(detail);
        Ok(())
    }

    pub fn index(&self, id: &str) -> Result<usize> {
        self.actions
            .iter()
            .position(|a| a.task.id == id)
            .ok_or_else(|| "unknown_action".into())
    }

    pub fn require_epoch(&self, input: &Value) -> Result<()> {
        check(input["epoch"].as_u64() == Some(self.epoch), "stale_epoch")
    }

    pub fn ready(&self) -> Result<()> {
        check(!self.stopped, "work_stopped")?;
        check(
            !self.actions.iter().any(|a| {
                a.state.pending()
                    || matches!(a.reconciliation(), Some("claim" | "settlement" | "cleanup"))
            }),
            "reconciliation_required",
        )
    }

    pub fn revise(&mut self, op: &str, input: &Value) -> Result<()> {
        self.require_epoch(input)?;
        match op {
            "stop" => {
                check(!self.stopped, "already_stopped")?;
                self.stopped = true;
            }
            "resume" => {
                check(self.stopped, "not_stopped")?;
                self.stopped = false;
            }
            "revise" => {
                let requirements = strings(input, "requirements")?;
                check(requirements != self.requirements, "unchanged_requirements")?;
                self.requirements = requirements;
            }
            "retarget" => {
                let goal = field(input, "goal")?.to_owned();
                check(goal != self.goal, "unchanged_goal")?;
                self.goal = goal;
                self.requirements = strings(input, "requirements")?;
                self.generation = self
                    .generation
                    .checked_add(1)
                    .ok_or("generation_exhausted")?;
            }
            "reassign" | "adjust" | "rollback" => {}
            _ => return Err("invalid_transition".into()),
        }
        self.epoch = self.epoch.checked_add(1).ok_or("epoch_exhausted")?;
        let mut stopped = Vec::new();
        let mut requested = Vec::new();
        for a in &mut self.actions {
            match a.state {
                State::Assigned | State::Acknowledged => {
                    a.state = State::Stopped;
                    stopped.push(a.task.id.clone());
                }
                State::Running | State::Acknowledging | State::Proposed => {
                    a.state = State::StopRequested;
                    requested.push(a.task.id.clone());
                }
                _ => {}
            }
        }
        let mut detail = json!({"goal":self.goal,"requirements":self.requirements,
            "stopped":stopped,"stopRequested":requested});
        if matches!(op, "revise" | "retarget" | "reassign")
            && self.coordination.get("policyId").is_some()
        {
            detail["previousCoordination"] = std::mem::replace(&mut self.coordination, json!({}));
        }
        self.event(op, detail)
    }

    pub fn assign(&mut self, task: Assignment, coordinated: bool) -> Result<()> {
        self.ready()?;
        check(
            valid_id(&task.id)
                && valid_id(&task.step_id)
                && !task.agent.trim().is_empty()
                && !task.model.trim().is_empty()
                && !task.step.trim().is_empty(),
            "invalid_assignment",
        )?;
        check(
            !task.scope.is_empty()
                && task.scope.iter().all(|p| self.scope.contains(p))
                && task.scope.iter().collect::<BTreeSet<_>>().len() == task.scope.len(),
            "outside_scope",
        )?;
        check(
            !self.actions.iter().any(|a| {
                a.task.id == task.id
                    || a.task.step_id == task.step_id
                        && a.generation == self.generation
                        && !matches!(a.state, State::Failed | State::Stopped)
                        && !(coordinated
                            && a.coordinated
                            && a.state == State::Completed
                            && task.assignment_rev > a.task.assignment_rev)
            }),
            "duplicate_action_or_step",
        )?;
        for dependency in &task.depends_on {
            let prior = &self.actions[self.index(dependency)?];
            check(
                prior.generation == self.generation
                    && !matches!(prior.state, State::Failed | State::Stopped),
                "invalid_dependency",
            )?;
        }
        let id = task.id.clone();
        self.actions.push(Action {
            task,
            generation: self.generation,
            epoch: self.epoch,
            state: State::Assigned,
            coordinated,
            evidence: Vec::new(),
            ack: None,
            receipt: None,
            binding: None,
            proposal: None,
            reviewed: false,
            run: None,
            intent: None,
            before_admission: false,
            grant: None,
            execution_grant: None,
            execution_settled: false,
            settled: false,
            cleanup_pending: false,
            stop_cause: None,
        });
        self.event("assign", json!({"id":id}))
    }

    pub fn eligible(&self, index: usize, ack: bool) -> Result<()> {
        self.ready()?;
        let a = &self.actions[index];
        authorized(&self.view()?, &a.task.id)?;
        check(
            a.state
                == if ack {
                    State::Assigned
                } else {
                    State::Acknowledged
                },
            "not_dispatchable",
        )?;
        Ok(())
    }

    pub fn begin(
        &mut self,
        index: usize,
        ack: bool,
        binding: Value,
        intent: Option<Value>,
        run: u64,
    ) -> Result<()> {
        self.eligible(index, ack)?;
        let a = &mut self.actions[index];
        check(
            binding["workId"] == self.work_id
                && binding["generation"] == self.generation
                && binding["epoch"] == self.epoch
                && binding["id"] == a.task.id
                && binding["stepId"] == a.task.step_id
                && binding["assignmentRev"] == a.task.assignment_rev
                && binding["agent"] == a.task.agent
                && binding["model"] == a.task.model
                && binding["evidence"].is_array()
                && (a.coordinated && !ack) == intent.is_some(),
            "invalid_binding",
        )?;
        a.binding = Some(binding);
        a.run = Some(run);
        a.before_admission = intent.is_some();
        a.intent = intent;
        a.state = if ack {
            State::Acknowledging
        } else {
            State::Running
        };
        let id = a.task.id.clone();
        self.event(if ack { "ack_start" } else { "start" }, json!({"id":id}))
    }

    pub fn close(&mut self, index: usize, state: State, kind: &str) -> Result<()> {
        let action = &mut self.actions[index];
        check(!action.state.terminal(), "already_terminal")?;
        action.state = state;
        let detail = json!({"id":action.task.id,"actionGeneration":action.generation,
            "actionEpoch":action.epoch,"agent":action.task.agent,"state":state});
        self.event(kind, detail)
    }

    pub fn finish(&mut self, index: usize, mut result: Value) -> Result<()> {
        let a = &mut self.actions[index];
        check(
            matches!(
                a.state,
                State::Acknowledging | State::Running | State::StopRequested | State::Unknown
            ),
            "stale_result",
        )?;
        let revoked = a.stop_cause.is_some()
            || a.state == State::StopRequested
            || a.epoch != self.epoch
            || a.generation != self.generation
            || self.stopped;
        let session = field(&result, "session")?;
        field(&result, "model")?;
        check(
            a.binding.as_ref() == Some(&result["binding"])
                && result["binding"].is_object()
                && result["binding"]["evidence"] == result["evidence"],
            "receipt_identity",
        )?;
        field(&result, "text")?;
        let evidence = result["evidence"].as_array().ok_or("invalid_evidence")?;
        check(evidence.len() == a.task.scope.len(), "invalid_evidence")?;
        for path in &a.task.scope {
            check(
                evidence.iter().any(|item| {
                    item["path"] == *path
                        && item.get("sha256").is_some_and(|v| {
                            v.is_null() || v.as_str().is_some_and(artifact::digest_valid)
                        })
                }),
                "invalid_evidence",
            )?;
        }
        if a.ack.is_none() {
            check(
                result.get("proposal").is_none_or(Value::is_null)
                    && result["binding"]["resume"].is_null(),
                "unexpected_proposal",
            )?;
            a.evidence = evidence.clone();
            a.ack = Some(result);
            if revoked {
                return self.close(index, State::Stopped, "ack_after_revocation");
            }
            return self.close(index, State::Acknowledged, "ack");
        }
        check(
            a.ack
                .as_ref()
                .is_some_and(|r| r["session"] == session && r["model"] == result["model"])
                && result["binding"]["resume"] == session,
            "session_mismatch",
        )?;
        let evidence = evidence.clone();
        let proposal = result
            .as_object_mut()
            .ok_or("invalid_receipt")?
            .remove("proposal");
        let state = if let Some(p) = proposal.filter(|v| !v.is_null()) {
            let proposal = artifact::Proposal::parse(p, &a.task.scope)?;
            check(
                evidence.iter().any(|e| {
                    e["path"] == proposal.path && e["sha256"] == json!(proposal.base_sha256)
                }),
                "proposal_base_mismatch",
            )?;
            a.proposal = Some(proposal);
            if revoked {
                State::Stopped
            } else {
                State::Proposed
            }
        } else {
            // A completed read-only turn needs no further authority. Its
            // history survives withdrawal, unlike a pending write permit.
            State::Completed
        };
        a.evidence = evidence;
        a.receipt = Some(result);
        self.close(
            index,
            state,
            if revoked {
                "finish_after_revocation"
            } else {
                "finish"
            },
        )
    }
}
