//! A running Agent never owns the LocalHost writer lock.
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use orditela_local::LocalHost;
use orditela_sdk::runtime::Store;
use orditela_sdk::work::artifact::{self, files};
use orditela_sdk::work::{Assignment, Result, State, Work, check, field};
use orditela_sdk::{agent, coordination};
use serde_json::{Value, json};

mod dispatch;
mod effects;

const KEY: &str = "work.v1";

struct Owner {
    host: Option<LocalHost>,
    version: u64,
    root: PathBuf,
    verifier: Value,
    work: Work,
}

fn absolute(path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    check(path.is_absolute(), "absolute_path_required")?;
    path.canonicalize().map_err(|_| "path_not_found".into())
}

fn verifier(input: &Value, root: &Path, dir: &Path) -> Result<Value> {
    if input.is_null() {
        return Ok(Value::Null);
    }
    let path = absolute(field(input, "path")?)?;
    check(
        !path.starts_with(root) && !path.starts_with(dir) && path.is_file(),
        "invalid_verifier",
    )?;
    let digest = field(input, "sha256")?;
    files::verify(
        Path::new("/"),
        path.strip_prefix("/")
            .ok()
            .and_then(Path::to_str)
            .ok_or("invalid_verifier")?,
        digest,
    )?;
    Ok(json!({"path":path,"sha256":digest}))
}

fn lock(dir: &Path, init: bool) -> Result<LocalHost> {
    let meta = dir.symlink_metadata().map_err(|_| "missing_work")?;
    check(
        meta.is_dir() && meta.mode() & 0o077 == 0,
        "private_directory_required",
    )?;
    if !init {
        check(dir.join("journal.sqlite3").is_file(), "missing_journal")?;
    }
    LocalHost::open_wait(dir).map_err(|_| "work_unavailable".into())
}

impl Owner {
    fn init(dir: &Path, input: &Value) -> Result<Self> {
        let work = Work::new(input)?;
        let root = absolute(field(input, "workspace")?)?;
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "missing_state_parent")?;
        check(
            root.is_dir() && !parent.starts_with(&root),
            "workspace_overlaps_state",
        )?;
        let verifier = verifier(&input["verifier"], &root, dir)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "new_directory_required")?;
        let host = lock(dir, true)?;
        let mut owner = Self {
            host: Some(host),
            version: 0,
            root,
            verifier,
            work,
        };
        owner.save()?;
        Ok(owner)
    }

    fn open(dir: &Path) -> Result<Self> {
        let host = lock(dir, false)?;
        let (version, bytes) = host.load(KEY).map_err(|_| "work_unavailable")?;
        check(version > 0, "work_not_initialized")?;
        let (root, verifier, work): (PathBuf, Value, Work) =
            serde_json::from_slice(&bytes).map_err(|_| "invalid_work")?;
        let mut owner = Self {
            host: Some(host),
            version,
            root,
            verifier,
            work,
        };
        effects::hydrate(&mut owner)?;
        Ok(owner)
    }

    fn save(&mut self) -> Result<()> {
        let value =
            serde_json::to_vec(&(&self.root, &self.verifier, effects::metadata(&self.work)?))
                .map_err(|_| "invalid_work")?;
        check(
            self.host
                .as_mut()
                .ok_or("writer_unavailable")?
                .compare_exchange(KEY, self.version, &value)
                .map_err(|_| "work_unavailable")?,
            "work_changed",
        )?;
        self.version += 1;
        Ok(())
    }

    fn target(&self, input: &Value) -> Result<usize> {
        self.work.require_epoch(input)?;
        let i = self.work.index(field(input, "id")?)?;
        check(
            self.work.actions[i].epoch == self.work.epoch,
            "stale_action",
        )?;
        Ok(i)
    }

    fn mark_installed(&mut self, index: usize, artifact: Value) -> Result<()> {
        let action = &mut self.work.actions[index];
        if let Some(reason @ ("lease_expired" | "publication_denied")) =
            artifact["notPublished"].as_str()
        {
            action.stop_cause = Some(reason.into());
            self.work
                .close(index, State::Stopped, "publication_denied")?;
            self.save()?;
            return Err(reason.into());
        }
        check(
            artifact == action.proposal.as_ref().ok_or("no_proposal")?.receipt(),
            "artifact_identity",
        )?;
        let receipt = action.receipt.as_mut().ok_or("no_receipt")?;
        receipt["artifact"] = artifact.clone();
        action.evidence.push(artifact);
        self.work.close(index, State::Completed, "published")?;
        self.save()
    }

    fn publication(&self, index: usize) -> Result<Value> {
        let action = &self.work.actions[index];
        let p = action.proposal.as_ref().ok_or("no_proposal")?;
        Ok(self.file_binding(index, p))
    }

    fn file_binding(&self, index: usize, p: &artifact::Proposal) -> Value {
        let action = &self.work.actions[index];
        json!({"workId":self.work.work_id,"epoch":action.epoch,"generation":action.generation,
            "id":action.task.id,"baseSha256":p.base_sha256,"artifact":p.receipt()})
    }

    fn proposal(&self, index: usize) -> Result<&artifact::Proposal> {
        let a = &self.work.actions[index];
        check(
            a.state == State::Proposed
                && a.generation == self.work.generation
                && a.epoch == self.work.epoch
                && !a.cleanup_pending
                && a.stop_cause.is_none()
                && !a.settled,
            "not_proposed",
        )?;
        let view = self.work.view()?;
        let subject = orditela_sdk::work::authorized(&view, &a.task.id)?;
        coordination::validate(&view, "start", subject)?;
        let p = a.proposal.as_ref().ok_or("missing_proposal")?;
        orditela_sdk::work::in_scope(&view, subject, &p.path)?;
        check(
            artifact::sha256(p.content.as_bytes()) == p.sha256,
            "proposal_identity",
        )?;
        Ok(p)
    }

    fn approval(&self, index: usize, input: &Value) -> Result<bool> {
        let consent = input["authorizePublication"] == true;
        check(
            !self.work.actions[index].coordinated || consent,
            "publication_authorization_required",
        )?;
        let p = self.proposal(index)?;
        if consent {
            match_proposal(p, input)?;
        }
        Ok(consent)
    }

    fn publish(&mut self, dir: &Path, input: &Value) -> Result<()> {
        self.work.ready()?;
        let index = self.target(input)?;
        let consent = self.approval(index, input)?;
        let action = &self.work.actions[index];
        let run = effects::publication(index);
        check(
            action.reviewed && action.run == Some(run),
            "review_required",
        )?;
        let proposal = self.proposal(index)?.clone();
        if !consent {
            match_proposal(&proposal, input)?;
        }
        let coordinated = action.coordinated;
        let payload = self.publication(index)?;
        let mut access = coordination::current(&self.work, index, dir, consent)?;
        let pin = effects::publication_pin(self, index, &payload)?.ok_or("missing_approval_pin")?;
        check(
            pin["state"] == "yielded" && pin["cancelled"] == false,
            "approval_mismatch",
        )?;
        if coordinated {
            dispatch::file_claim(dir, self, input, index, &payload, &mut access)?;
        }
        let prepared = (|| {
            check(self.publication(index)? == payload, "publication_changed")?;
            for e in &self.work.actions[index].evidence {
                access.check()?;
                files::verify_source(&self.root, field(e, "path")?, e["sha256"].as_str())?;
            }
            access.check()?;
            files::stage(&self.root, &proposal)
        })();
        let stage = match prepared {
            Ok(stage) => stage,
            Err(e) => {
                if coordinated {
                    dispatch::close_unsent(dir, self, index, run, "publication_denied")?;
                }
                return Err(e);
            }
        };
        let mut proposal = proposal;
        proposal.stamp = Some(stage.stamp);
        proposal.staging = Some(stage.temporary().into());
        self.work.actions[index].proposal = Some(proposal.clone());
        self.work.close(index, State::Publishing, "commit")?;
        self.save()?;
        let mut stage = Some(stage);
        let root = self.root.clone();
        let task = effects::execute(self, run, true, &payload, || {
            match stage.take()?.install(&proposal, Some(&access)) {
                Ok(()) => files::installed(&root, &proposal)
                    .ok()?
                    .then(|| proposal.receipt()),
                Err(reason)
                    if matches!(reason.as_str(), "publication_denied" | "lease_expired") =>
                {
                    Some(json!({"notPublished":reason}))
                }
                Err(_) => None,
            }
        })?;
        match effects::receipt(&task) {
            Ok(receipt) => self.mark_installed(index, receipt),
            Err(e) => {
                self.work
                    .close(index, State::Unknown, "install_unconfirmed")?;
                self.save()?;
                Err(e)
            }
        }
    }

    fn settle(&mut self, dir: &Path) -> Result<()> {
        for index in 0..self.work.actions.len() {
            if self.work.actions[index].reconciliation() == Some("settlement") {
                self.settle_one(dir, index)?;
            }
        }
        Ok(())
    }

    fn settle_one(&mut self, dir: &Path, index: usize) -> Result<()> {
        let action = &self.work.actions[index];
        let execution = action.execution_grant.is_some() && !action.execution_settled;
        if (action.settled && !execution) || action.cleanup_pending {
            return Ok(());
        }
        let state = match action.state {
            State::Completed => "completed",
            State::Stopped => "stopped",
            State::Failed => "failed",
            _ => return Ok(()),
        };
        // The local outcome is already durable. Never hold its writer while
        // waiting on an independent sidecar, or save over intervening controls.
        drop(self.host.take().ok_or("writer_unavailable")?);
        let original_result =
            if let Some(turn) = action.execution_grant.as_ref().filter(|_| execution) {
                let mut original = action.receipt.clone().ok_or("missing_execution_receipt")?;
                original
                    .as_object_mut()
                    .ok_or("invalid_execution_receipt")?
                    .remove("artifact");
                coordination::settle(dir, turn, state, &original)
                    .map_err(|_| "execution_settlement_unconfirmed")
            } else {
                Ok(())
            };
        let result = if action.settled {
            Ok(true)
        } else if let Some(grant) = &action.grant {
            coordination::settle(
                dir,
                grant,
                state,
                action.receipt.as_ref().unwrap_or(&Value::Null),
            )
            .map(|()| true)
            .map_err(|_| "settlement_unconfirmed")
        } else if action.before_admission {
            Ok(true)
        } else {
            coordination::reconcile_unsent(dir, action.intent.as_ref().ok_or("missing_intent")?)
                .map_err(|_| "claim_lookup_unconfirmed")
        };
        let mut current = Self::open(dir)?;
        let after = current
            .work
            .actions
            .get(index)
            .ok_or("settlement_identity")?;
        check(
            current.work.work_id == self.work.work_id
                && after.task.id == action.task.id
                && after.run == action.run
                && after.state == action.state
                && after.intent == action.intent
                && after.grant == action.grant
                && after.execution_grant == action.execution_grant
                && after.receipt == action.receipt,
            "settlement_identity",
        )?;
        let confirmed = execution && !after.execution_settled && original_result.is_ok();
        let settled = !after.settled && result == Ok(true);
        if confirmed {
            current.work.actions[index].execution_settled = true;
            current.work.event(
                "execution_settled",
                json!({"id":action.task.id,"run":effects::turn(index,false)}),
            )?;
        }
        if settled {
            current.work.actions[index].settled = true;
            current
                .work
                .event("settled", json!({"id":action.task.id,"run":action.run}))?;
        }
        if settled || confirmed {
            current.save()?;
        }
        *self = current;
        if !self.work.actions[index].execution_settled {
            original_result?;
        }
        if !self.work.actions[index].settled {
            result?;
        }
        Ok(())
    }
}

fn coordinate(dir: &Path, op: &str, input: &Value) -> Result<Value> {
    let op = if op == "replan" { "adjust" } else { op };
    let mut request = json!({});
    if matches!(op, "apply" | "plan") {
        request["steps"] = input["steps"].clone();
    }
    if op == "apply" {
        let source = Owner::open(&absolute(field(input, "sourceState")?)?)?;
        source.work.ready()?;
        request["sourceCoordination"] = source.work.coordination;
    }
    let owner = Owner::open(dir)?;
    owner.work.require_epoch(input)?;
    owner.work.ready()?;
    if op == "assess" {
        check(owner.verifier.is_object(), "verifier_required")?;
        request["verifier"] = verifier(&owner.verifier, &owner.root, dir)?;
    }
    let version = owner.version;
    let view = owner.work.view()?;
    let root = owner.root.clone();
    drop(owner);
    let change = coordination::change(&view, op, &request, &root)?;
    let mut owner = Owner::open(dir)?;
    check(owner.version == version, "work_changed")?;
    if matches!(op, "adjust" | "rollback") {
        owner.work.revise(op, input)?;
    } else {
        owner.work.event(op, json!({}))?;
    }
    owner.work.coordination = change["coordination"].clone();
    let planned = owner.work.view()?;
    for action in change["assignments"].as_array().ok_or("invalid_plan")? {
        coordination::validate(&planned, "assign", action)?;
        if matches!(op, "plan" | "apply") {
            check(
                !owner.work.actions.iter().any(|a| {
                    a.generation == owner.work.generation
                        && a.state == State::Completed
                        && action["stepId"] == a.task.step_id
                }),
                "completed_step",
            )?;
        }
        let task = serde_json::from_value(action.clone()).map_err(|_| "invalid_plan")?;
        owner.work.assign(task, true)?;
    }
    owner.save()?;
    if matches!(op, "adjust" | "rollback") {
        dispatch::cancel(dir, &mut owner)?;
    }
    owner.work.view()
}

fn match_proposal(p: &artifact::Proposal, input: &Value) -> Result<()> {
    check(
        field(input, "path")? == p.path && field(input, "sha256")? == p.sha256,
        "proposal_changed",
    )
}

fn assignment(input: &Value) -> Result<Assignment> {
    let mut raw = input.clone();
    let obj = raw.as_object_mut().ok_or("invalid_assignment")?;
    obj.remove("epoch");
    check(
        !obj.contains_key("policyId") && !obj.contains_key("assignmentRev"),
        "reserved_assignment_fields",
    )?;
    serde_json::from_value(raw).map_err(|_| "invalid_assignment".into())
}

fn run(dir: &Path, op: &str, input: &Value) -> Result<Value> {
    if op == "init" {
        return Owner::init(dir, input)?.work.view();
    }
    if matches!(op, "ack" | "start") {
        return dispatch::dispatch(dir, input, op == "ack");
    }
    if matches!(
        op,
        "plan" | "replan" | "adjust" | "rollback" | "apply" | "assess"
    ) {
        return coordinate(dir, op, input);
    }
    let mut owner = Owner::open(dir)?;
    match op {
        "status" => {}
        "lookup" => {
            let index = owner.work.index(field(input, "id")?)?;
            if input["includeProposal"] == true {
                check(
                    input["phase"] == "start" && owner.target(input)? == index,
                    "proposal_history_identity",
                )?;
                owner.work.ready()?;
                let original = effects::inspect(&mut owner, effects::turn(index, false))?;
                check(
                    original["state"] == "settled" && original["context"] == input["id"],
                    "missing_execution_receipt",
                )?;
                let p = owner.proposal(index)?;
                return Ok(
                    json!({"id":input["id"],"epoch":input["epoch"],"effect":original["effect"],
                    "proposal":{"path":p.path,"content":p.content,"baseSha256":p.base_sha256,"sha256":p.sha256}}),
                );
            }
            if let Some(phase) = input.get("phase") {
                let run = match phase.as_str() {
                    Some("ack") => effects::turn(index, true),
                    Some("start") => effects::turn(index, false),
                    Some("commit") => effects::publication(index),
                    _ => return Err("invalid_phase".into()),
                };
                let publication = run == effects::publication(index);
                if owner.work.actions[index].run == Some(run)
                    || (publication && owner.work.actions[index].proposal.is_some())
                {
                    dispatch::lookup(dir, &mut owner, index)?;
                }
                let task = if publication {
                    effects::publication_pin(&owner, index, &owner.publication(index)?)?
                } else {
                    Some(effects::inspect(&mut owner, run)?)
                };
                if let Some(task) = &task {
                    check(task["context"] == input["id"], "receipt_identity")?;
                }
                owner.settle(dir)?;
                let mut view = owner.work.view()?;
                view["lookup"] = match task {
                    Some(task) => {
                        json!({"id":input["id"],"phase":phase,"run":run,"effect":task["effect"],
                        "state":task["state"],"cancelled":task["cancelled"]})
                    }
                    None => json!({"id":input["id"],"phase":phase,"run":run,"state":"absent"}),
                };
                return Ok(view);
            }
            dispatch::lookup(dir, &mut owner, index)?;
        }
        "context" => return agent::query(&owner.work, dir, &owner.root, input),
        "review" => {
            owner.work.ready()?;
            let i = owner.target(input)?;
            let consent = owner.approval(i, input)?;
            let access = coordination::current(&owner.work, i, dir, consent)?;
            let action = &owner.work.actions[i];
            if !action.reviewed {
                let run = effects::publication(i);
                let payload = owner.publication(i)?;
                access.check()?;
                effects::begin(&mut owner, i, run, &payload)?;
                access.check()?;
                owner.work.actions[i].run = Some(run);
                owner.work.actions[i].reviewed = true;
                owner.work.event("review", json!({"id":input["id"]}))?;
                owner.save()?;
            }
            let action = &owner.work.actions[i];
            access.check()?;
            return Ok(
                json!({"id":action.task.id,"epoch":action.epoch,"proposal":action.proposal}),
            );
        }
        "commit" => owner.publish(dir, input)?,
        "stop" if input.get("id").is_some() => {
            let index = owner.target(input)?;
            let p = owner.proposal(index)?;
            match_proposal(p, input)?;
            owner
                .work
                .close(index, State::StopRequested, "proposal_withdrawal_requested")?;
            owner.save()?;
            dispatch::lookup(dir, &mut owner, index)?;
            if owner.work.actions[index].reconciliation() == Some("settlement") {
                owner.settle_one(dir, index)?;
            }
            return owner.work.view();
        }
        "assign" => {
            owner.work.require_epoch(input)?;
            coordination::validate(&owner.work.view()?, "assign", input)?;
            owner.work.assign(assignment(input)?, false)?;
            owner.save()?;
        }
        "stop" | "resume" | "revise" | "retarget" | "reassign" => {
            owner.work.revise(op, input)?;
            owner.save()?;
            dispatch::cancel(dir, &mut owner)?;
        }
        _ => return Err("invalid_work_action".into()),
    }
    if matches!(
        op,
        "lookup" | "commit" | "stop" | "revise" | "retarget" | "reassign"
    ) {
        owner.settle(dir)?;
    }
    owner.work.view()
}

pub fn command(dir: &Path, op: &str) -> Result<()> {
    let input = if op == "status" {
        json!({})
    } else {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|_| "unreadable_request")?;
        serde_json::from_slice(&buf).map_err(|_| "invalid_json")?
    };
    check(input.is_object(), "invalid_request")?;
    println!("{}", run(dir, op, &input)?);
    Ok(())
}

#[cfg(test)]
#[test]
fn coordinated_requests_need_new_consent_before_pin_creation() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("repo");
    std::fs::create_dir(&workspace).unwrap();
    let note = workspace.join("note.md");
    std::fs::write(&note, b"Review").unwrap();
    let dir = root.path().join("state");
    run(
        &dir,
        "init",
        &json!({"workId":"review","workspace":workspace,"goal":"Review",
        "requirements":[],"scope":["note.md"]}),
    )
    .unwrap();
    let original = run(
        &dir,
        "plan",
        &json!({"epoch":1,"steps":[{"stepId":"note","step":"Review",
        "agent":"codex","model":"default","scope":["note.md"]}]}),
    )
    .unwrap();
    let id = &original["actions"][0]["id"];
    for op in ["review", "commit"] {
        for input in [
            json!({"epoch":1,"id":id}),
            json!({"epoch":1,"id":id,"authorizePublication":false,"path":"note.md","sha256":artifact::sha256(b"Review")}),
            json!({"epoch":1,"id":id,"authorizePublication":"true"}),
        ] {
            assert_eq!(
                run(&dir, op, &input).unwrap_err(),
                "publication_authorization_required"
            );
            assert_eq!(run(&dir, "status", &json!({})).unwrap(), original);
            let owner = Owner::open(&dir).unwrap();
            assert!(
                orditela_sdk::runtime::inspect_existing(
                    owner.host.as_ref().unwrap(),
                    effects::publication(0) as i64,
                    &owner.work.work_id
                )
                .unwrap()
                .is_none()
            );
        }
    }
    assert_eq!(std::fs::read(note).unwrap(), b"Review");
}
