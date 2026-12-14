//! Only the operator's pinned verifier can supply an acceptance decision.
use super::{Plan, Result, action_by_id, actions, check, digest, text};
use crate::work::{artifact::deliveries, in_scope, sha256, verify_source};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn verifier_hash(path: &Path) -> Result<String> {
    check(
        path.metadata().is_ok_and(|m| m.is_file()),
        "invalid_verifier",
    )?;
    Ok(sha256(
        &std::fs::read(path).map_err(|_| "verifier_unreadable")?,
    ))
}
fn subjects(work: &Value, plan: &Plan, root: &Path) -> Result<Vec<Value>> {
    let mut subjects = Vec::new();
    let versions = deliveries(work)?;
    let mut delivered = BTreeSet::new();
    for step in &plan.steps {
        let id = &step.step_id;
        let assignment = plan.current.get(id).ok_or("missing_assignment")?;
        let action = action_by_id(work, assignment)?;
        check(
            action["state"] == "completed"
                && action["generation"] == plan.generation
                && action["receipt"].is_object()
                && action["stepId"] == *id,
            "work_not_delivered",
        )?;
        let receipt = &action["receipt"];
        let file = &receipt["artifact"];
        if file.is_null() {
            continue;
        }
        let path = text(file, "path")?;
        let (owner, hash) = versions.latest(path).ok_or("missing_publication")?;
        if owner != assignment {
            continue;
        }
        delivered.insert(path);
        in_scope(work, action, path)?;
        verify_source(root, path, Some(hash))?;
        subjects.push(json!({"stepId":id,"step":action["step"],"actionId":action["id"],
            "agent":action["agent"],"model":action["model"],"assignmentRev":action["assignmentRev"],
            "artifact":receipt["artifact"],"evidence":action["evidence"],"receiptSha256":digest(receipt)}));
    }
    check(!subjects.is_empty(), "no_delivered_artifact")?;
    if let Some(previous) = plan.assessments.last() {
        for prior in previous["actions"].as_array().ok_or("invalid_assessment")? {
            check(
                delivered.contains(text(&prior["artifact"], "path")?),
                "prior_deliverable_missing",
            )?;
        }
    }
    Ok(subjects)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    binding: String,
    results: std::collections::BTreeMap<String, bool>,
}

pub(super) fn verify(work: &Value, plan: &Plan, verifier: &Value, root: &Path) -> Result<Value> {
    let root = root.canonicalize().map_err(|_| "missing_workspace")?;
    let path = Path::new(text(verifier, "path")?);
    let expected = text(verifier, "sha256")?;
    check(
        path.is_absolute()
            && !path.starts_with(&root)
            && path.canonicalize().is_ok_and(|p| p == path)
            && verifier_hash(path)? == expected,
        "untrusted_verifier",
    )?;
    let entries = subjects(work, plan, &root)?;
    let facts = json!({"workId":plan.work_id,"goal":work["goal"],"generation":plan.generation,
        "requirements":work["requirements"],"policyId":plan.policy_id,"verifierSha256":expected,
        "actions":entries});
    let binding = digest(&facts);
    check(
        !plan.assessments.iter().any(|a| a["binding"] == binding),
        "already_assessed",
    )?;
    let request = json!({"binding":binding,"facts":facts});
    let mut child = Command::new(path)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "verifier_unavailable")?;
    let mut stdin = child.stdin.take().ok_or("verifier_input_unavailable")?;
    let sent = writeln!(stdin, "{request}");
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|_| "verifier_interrupted")?;
    check(sent.is_ok() && output.status.success(), "verifier_failed")?;
    let verdict: Verdict =
        serde_json::from_slice(&output.stdout).map_err(|_| "invalid_verifier_output")?;
    check(
        verdict.binding == binding
            && verdict.results.len() == entries.len()
            && entries.iter().all(|a| {
                a["stepId"]
                    .as_str()
                    .is_some_and(|id| verdict.results.contains_key(id))
            }),
        "incomplete_verification",
    )?;
    check(
        verifier_hash(path)? == expected && subjects(work, plan, &root)? == entries,
        "review_inputs_changed",
    )?;
    let rejected: BTreeSet<_> = verdict
        .results
        .into_iter()
        .filter_map(|(k, ok)| (!ok).then_some(k))
        .collect();
    let policies: BTreeSet<_> = plan
        .changes
        .iter()
        .filter_map(|v| v["policyId"].as_str())
        .collect();
    let rework = actions(work)?
        .iter()
        .filter(|a| {
            a["state"] == "completed"
                && a["receipt"]["artifact"].is_object()
                && a["policyId"]
                    .as_str()
                    .is_some_and(|id| policies.contains(id))
                && a["stepId"]
                    .as_str()
                    .and_then(|id| plan.current.get(id))
                    .is_some_and(|current| a["id"] != *current)
        })
        .count();
    Ok(
        json!({"binding":binding,"verifierSha256":expected,"policyId":plan.policy_id,
        "accepted":rejected.is_empty(),"rejected":rejected,"actions":entries,"rework":rework}),
    )
}
