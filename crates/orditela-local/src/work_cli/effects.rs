//! Route both phases and the reviewed publication through the SDK journal.
//! Run numbers derive from the append-only action position, not the CLI caller.
use super::*;
use orditela_sdk::runtime::Runtime;

pub(super) fn turn(index: usize, ack: bool) -> u64 {
    3 * index as u64 + if ack { 1 } else { 2 }
}

pub(super) fn publication(index: usize) -> u64 {
    3 * index as u64 + 3
}

// Only the SDK ledger stores outcome bytes. All three phases are looked up
// by their original identity; work metadata is not an independent receipt.
pub(super) fn metadata(work: &Work) -> Result<Value> {
    let mut stored = serde_json::to_value(work).map_err(|_| "invalid_work")?;
    for (i, a) in stored["actions"]
        .as_array_mut()
        .ok_or("invalid_work")?
        .iter_mut()
        .enumerate()
    {
        for (key, ack) in [("ack", true), ("receipt", false)] {
            if a[key].is_object() {
                a[key] = json!(turn(i, ack));
            }
        }
        if a["proposal"].is_object() {
            a["proposal"]["content"] = json!("");
        }
    }
    Ok(stored)
}

pub(super) fn hydrate(owner: &mut Owner) -> Result<()> {
    for index in 0..owner.work.actions.len() {
        for ack in [true, false] {
            let a = &owner.work.actions[index];
            let reference = if ack { &a.ack } else { &a.receipt };
            let Some(reference) = reference else { continue };
            let run = turn(index, ack);
            check(*reference == run, "invalid_receipt_reference")?;
            let pin = inspect(owner, run)?;
            let mut result = receipt(&pin)?;
            result
                .as_object_mut()
                .ok_or("invalid_receipt")?
                .remove("_supervision");
            let action = &owner.work.actions[index];
            let binding = &result["binding"];
            check(
                pin["kind"] == "call-model"
                    && pin["context"] == action.task.id
                    && pin["binding"] == artifact::sha256(binding.to_string().as_bytes())
                    && binding["id"] == action.task.id
                    && binding["workId"] == owner.work.work_id
                    && binding["epoch"] == action.epoch
                    && binding["generation"] == action.generation
                    && binding["stepId"] == action.task.step_id
                    && binding["agent"] == action.task.agent
                    && binding["model"] == action.task.model
                    && binding["assignmentRev"] == action.task.assignment_rev
                    && result["evidence"] == binding["evidence"],
                "receipt_identity",
            )?;
            if ack {
                owner.work.actions[index].ack = Some(result);
                continue;
            }
            let a = &mut owner.work.actions[index];
            check(
                a.binding.as_ref() == Some(&result["binding"])
                    && a.ack.as_ref().is_some_and(|ack| {
                        ack["session"] == result["session"]
                            && ack["model"] == result["model"]
                            && ack["session"] == result["binding"]["resume"]
                    }),
                "session_mismatch",
            )?;
            if let Some(p) = &mut a.proposal {
                let content = result["proposal"]["content"]
                    .as_str()
                    .ok_or("missing_proposal")?;
                check(
                    artifact::sha256(content.as_bytes()) == p.sha256
                        && result["proposal"]["path"] == p.path
                        && result["proposal"].get("baseSha256") == Some(&json!(p.base_sha256)),
                    "proposal_identity",
                )?;
                p.content = content.to_string();
                if a.state == State::Completed {
                    let expected = p.receipt();
                    let installed = receipt(&inspect(owner, publication(index))?)?;
                    check(installed == expected, "artifact_identity")?;
                    result["artifact"] = installed;
                }
            }
            result
                .as_object_mut()
                .ok_or("invalid_receipt")?
                .remove("proposal");
            owner.work.actions[index].receipt = Some(result);
        }
    }
    Ok(())
}

fn command(runtime: &mut Runtime<&mut LocalHost>, request: Value) -> Result<Value> {
    runtime
        .request(request, |_| None)
        .map_err(|_| "runtime_refused".into())
}

fn open(owner: &mut Owner, load: bool) -> Result<Runtime<&mut LocalHost>> {
    let mut runtime = Runtime::new(owner.host.as_mut().ok_or("writer_unavailable")?);
    let kinds = ["call-model", "write-artifact"];
    let ceiling = kinds
        .iter()
        .filter_map(|k| orditela_sdk::kind_from_tag(k))
        .fold(0, |a, k| a | k.bit());
    let catalog = command(
        &mut runtime,
        json!({"op":"open","domain":owner.work.work_id,
        "channels":kinds,"allowed":kinds,"ceiling":ceiling}),
    )?;
    if load {
        static PLUGIN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        let plugin = PLUGIN
            .get_or_init(|| {
                let exe = std::env::current_exe().and_then(std::fs::read).ok()?;
                Some(artifact::sha256(&exe))
            })
            .as_deref()
            .ok_or("host_unavailable")?;
        command(&mut runtime, json!({"op":"load","plugin":plugin}))?;
        if catalog["plugin"] != plugin {
            command(
                &mut runtime,
                json!({"op":"activate","plugin":plugin,"expected":catalog["generation"]}),
            )?;
        }
    }
    Ok(runtime)
}

fn existing(owner: &Owner, run: u64) -> Result<Option<Value>> {
    orditela_sdk::runtime::inspect_existing(
        owner.host.as_ref().ok_or("writer_unavailable")?,
        run.try_into().map_err(|_| "invalid_run")?,
        &owner.work.work_id,
    )
    .map_err(|_| "pin_unconfirmed".into())
}

pub(super) fn publication_pin(
    owner: &Owner,
    index: usize,
    payload: &Value,
) -> Result<Option<Value>> {
    let run = publication(index);
    let action = &owner.work.actions[index];
    let Some(pin) = existing(owner, run)? else {
        check(
            !action.reviewed && action.run != Some(run),
            "missing_approval_pin",
        )?;
        return Ok(None);
    };
    check(
        pin["kind"] == "write-artifact"
            && pin["context"] == action.task.id
            && pin["binding"] == artifact::sha256(payload.to_string().as_bytes()),
        "approval_mismatch",
    )?;
    Ok(Some(pin))
}

pub(super) fn withdraw_pin(
    owner: &mut Owner,
    index: usize,
    payload: &Value,
) -> Result<Option<Value>> {
    let Some(pin) = publication_pin(owner, index, payload)? else {
        return Ok(None);
    };
    match pin["state"].as_str() {
        Some("ready" | "yielded") => {
            let closed = cancel(owner, publication(index))?;
            check(
                closed["effect"] == pin["effect"]
                    && closed["state"] == "stopped"
                    && closed["cancelled"] == true,
                "cancellation_unconfirmed",
            )?;
            Ok(Some(closed))
        }
        Some("stopped") if pin["cancelled"] == true => Ok(Some(pin)),
        Some("in_doubt" | "settled") => Ok(Some(pin)),
        _ => Err("pin_unconfirmed".into()),
    }
}

pub(super) fn begin(owner: &mut Owner, index: usize, run: u64, payload: &Value) -> Result<()> {
    let action = &owner.work.actions[index];
    let kind = if run == publication(index) {
        "write-artifact"
    } else {
        "call-model"
    };
    let binding = artifact::sha256(payload.to_string().as_bytes());
    let request = json!({"op":"begin","run":run,"kind":kind,"context":action.task.id,
        "channels":[kind],"payload":payload.to_string(),"binding":binding});
    let prior = existing(owner, run)?;
    let mut runtime = open(owner, true)?;
    // A crash may have persisted Begin before the work metadata CAS.
    // Only a matching, still-unsent pin can be attached in that window.
    if let Some(task) = prior {
        check(
            task["binding"] == binding
                && task["context"] == request["context"]
                && task["kind"] == kind
                && task["cancelled"] == false,
            "pin_conflict",
        )?;
        if kind == "write-artifact" && task["state"] == "yielded" {
            return Ok(());
        }
        check(task["state"] == "ready", "lookup_required")?;
    } else {
        command(&mut runtime, request)?;
    }
    if kind == "write-artifact" {
        let approval = command(&mut runtime, json!({"op":"yield","run":run}))?;
        check(approval["state"] == "yielded", "approval_not_pending")?;
    }
    Ok(())
}

pub(super) fn execute(
    owner: &mut Owner,
    run: u64,
    approval: bool,
    payload: &Value,
    mut dispatch: impl FnMut() -> Option<Value>,
) -> Result<Value> {
    let op = if approval { "resume" } else { "execute" };
    let binding = artifact::sha256(payload.to_string().as_bytes());
    let mut runtime = open(owner, true)?;
    runtime
        .request(json!({"op":op,"run":run,"binding":binding}), |request| {
            if request["event"] != "dispatch"
                || request["run"] != run
                || request["binding"] != binding
            {
                return None;
            }
            let outcome = dispatch()?;
            Some(json!({"effect":request["effect"],"outcome":outcome.to_string()}))
        })
        .map_err(|_| "dispatch_unconfirmed".into())
}

pub(super) fn inspect(owner: &mut Owner, run: u64) -> Result<Value> {
    command(&mut open(owner, false)?, json!({"op":"inspect","run":run}))
}

pub(super) fn cancel(owner: &mut Owner, run: u64) -> Result<Value> {
    command(&mut open(owner, false)?, json!({"op":"cancel","run":run}))
}

pub(super) fn recover(owner: &mut Owner, run: u64, outcome: Option<Value>) -> Result<Value> {
    let task = open(owner, false)?
        .request(json!({"op":"recover","run":run}), |request| {
            if request["event"] != "lookup" || request["run"] != run {
                return None;
            }
            Some(json!({"effect":request["effect"],"outcome":outcome.as_ref()?.to_string()}))
        })
        .map_err(|_| "lookup_unconfirmed")?;
    receipt(&task)
}

pub(super) fn receipt(task: &Value) -> Result<Value> {
    check(task["state"] == "settled", "outcome_unknown")?;
    serde_json::from_str(field(task, "outcome")?).map_err(|_| "invalid_outcome".into())
}
