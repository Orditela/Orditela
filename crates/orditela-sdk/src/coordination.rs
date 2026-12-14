//! Assignment decisions for the work host. The host alone commits changes and launches agents.
use crate::work::{action as action_by_id, authorized, digest, in_scope};
use orditela_evolution as evo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod assessment;
mod ports;
pub use ports::resource;
pub use ports::{
    authority::{Authority, current},
    authorize, claim_intent, file_intent, lookup_grant, reconcile_unsent, renew, settle,
};

type Result<T> = std::result::Result<T, String>;

fn check(ok: bool, reason: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.to_owned()) }
}

fn text<'a>(val: &'a Value, key: &str) -> Result<&'a str> {
    val[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing_work_field".into())
}

fn number(val: &Value, key: &str) -> Result<u64> {
    val[key]
        .as_u64()
        .ok_or_else(|| "missing_work_version".into())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Worker {
    agent: String,
    model: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Step {
    step_id: String,
    step: String,
    agent: String,
    model: String,
    scope: Vec<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    alternatives: Vec<Worker>,
}

impl Step {
    fn primary(&self) -> Worker {
        Worker {
            agent: self.agent.clone(),
            model: self.model.clone(),
        }
    }

    fn select(&self, policy: &evo::Policy) -> Result<Worker> {
        let primary = self.primary();
        let workers: Vec<_> = std::iter::once(&primary)
            .chain(&self.alternatives)
            .collect();
        let eligible: Vec<_> = workers.iter().map(|worker| digest(*worker)).collect();
        let selected = policy
            .select_pinned(&self.step_id, &eligible)
            .map_err(|_| "stale_worker_grant")?;
        workers
            .into_iter()
            .zip(&eligible)
            .find_map(|(worker, id)| (id == selected).then(|| worker.clone()))
            .ok_or_else(|| "no_eligible_worker".into())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Plan {
    work_id: String,
    generation: u64,
    contract: String,
    steps: Vec<Step>,
    current: BTreeMap<String, String>,
    policy: BTreeMap<String, String>,
    policy_id: String,
    assessments: Vec<Value>,
    changes: Vec<Value>,
    source: Option<Value>,
}

fn contract(work: &Value) -> String {
    digest(&(
        &work["goal"],
        &work["requirements"],
        &work["scope"],
        &work["generation"],
    ))
}

fn actions(work: &Value) -> Result<&[Value]> {
    work["actions"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "missing_actions".into())
}

fn state(work: &Value) -> Result<Plan> {
    let plan: Plan =
        serde_json::from_value(work["coordination"].clone()).map_err(|_| "missing_plan")?;
    check(
        plan.work_id == text(work, "workId")? && plan.contract == contract(work),
        "stale_plan",
    )?;
    Ok(plan)
}

fn read_steps(work: &Value, input: &Value) -> Result<Vec<Step>> {
    let mut steps: Vec<Step> =
        serde_json::from_value(input["steps"].clone()).map_err(|_| "invalid_steps")?;
    check(!steps.is_empty(), "missing_steps")?;

    let mut seen = BTreeSet::new();
    let mut last = BTreeMap::new();
    for (step, raw) in steps
        .iter_mut()
        .zip(input["steps"].as_array().ok_or("invalid_steps")?)
    {
        check(
            !step.step_id.trim().is_empty()
                && !step.step.trim().is_empty()
                && !step.agent.trim().is_empty()
                && !step.model.trim().is_empty()
                && !step.scope.is_empty(),
            "incomplete_assignment",
        )?;
        check(
            step.alternatives.iter().all(|w| {
                !w.agent.trim().is_empty() && !w.model.trim().is_empty() && w.agent != step.agent
            }),
            "invalid_alternative",
        )?;
        check(
            step.depends_on.iter().all(|s| seen.contains(s)) && seen.insert(step.step_id.clone()),
            "invalid_dependency_order",
        )?;
        let mut deps: BTreeSet<String> = step.depends_on.drain(..).collect();
        for file in &step.scope {
            in_scope(work, raw, file)?;
            // The most recent owner of an overlapping file already depends on all earlier owners.
            if let Some(previous) = last.insert(file.clone(), step.step_id.clone()) {
                check(previous != step.step_id, "duplicate_scope_path")?;
                deps.insert(previous);
            }
        }
        step.depends_on = deps.into_iter().collect();
    }
    Ok(steps)
}

fn initial(work: &Value, input: &Value) -> Result<Plan> {
    Ok(Plan {
        work_id: text(work, "workId")?.to_owned(),
        generation: number(work, "generation")?,
        contract: contract(work),
        steps: read_steps(work, input)?,
        current: BTreeMap::new(),
        policy: BTreeMap::new(),
        policy_id: String::new(),
        assessments: Vec::new(),
        changes: Vec::new(),
        source: None,
    })
}

impl Plan {
    fn policy(&self) -> evo::Policy {
        let mut p = evo::Policy::baseline(&self.contract, &self.policy_id);
        p.rules.clone_from(&self.policy);
        p
    }

    fn grant(&self) -> evo::Grant {
        evo::Grant {
            scope: self.contract.clone(),
            conditions: self.steps.iter().map(|s| s.step_id.clone()).collect(),
            channels: self
                .steps
                .iter()
                .flat_map(|s| s.alternatives.iter().map(digest))
                .collect(),
        }
    }

    fn assignment(&self, step: &Step, policy: &evo::Policy, rev: u64) -> Result<Value> {
        let owner = step.select(policy)?;
        let deps = step
            .depends_on
            .iter()
            .map(|id| self.current.get(id).ok_or("missing_dependency"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let id = format!("work-{}", digest(&(&policy.version, &step.step_id)));
        Ok(
            json!({"id":id,"stepId":step.step_id,"agent":owner.agent,"model":owner.model,
            "step":step.step,"scope":step.scope,"dependsOn":deps,"assignmentRev":rev,"policyId":policy.version}),
        )
    }
}
fn import(plan: &mut Plan, input: &Value) -> Result<()> {
    let source: Plan = serde_json::from_value(input["sourceCoordination"].clone())
        .map_err(|_| "missing_source_policy")?;
    let last = source
        .assessments
        .last()
        .ok_or("missing_source_assessment")?;
    check(
        source.work_id != plan.work_id
            && !source.policy.is_empty()
            && last["accepted"] == true
            && last["policyId"] == source.policy_id
            && source.assessments.iter().any(|v| v["accepted"] == false),
        "unverified_source_policy",
    )?;
    for step in &plan.steps {
        if let Some(rule) = source.policy.get(&step.step_id) {
            let origin = source
                .steps
                .iter()
                .find(|s| s.step_id == step.step_id)
                .ok_or("missing_source_step")?;
            let target = step
                .alternatives
                .iter()
                .find(|worker| digest(*worker) == *rule)
                .ok_or("policy_not_authorized_for_step")?;
            check(
                step.primary() == origin.primary()
                    && last["actions"].as_array().is_some_and(|entries| {
                        entries.iter().any(|a| {
                            a["stepId"] == step.step_id
                                && a["agent"] == target.agent
                                && a["model"] == target.model
                                && a["artifact"].is_object()
                        })
                    }),
                "policy_not_authorized_for_step",
            )?;
            plan.policy.insert(step.step_id.clone(), rule.clone());
        }
    }
    check(!plan.policy.is_empty(), "no_matching_policy")?;
    plan.source = Some(json!({"workId":source.work_id,"policyId":source.policy_id,
        "binding":last["binding"],"verifierSha256":last["verifierSha256"],
        "rework":last["rework"],"steps":source.steps.len()}));
    Ok(())
}

fn adjust(work: &Value, plan: &mut Plan) -> Result<BTreeSet<String>> {
    let mut retry = BTreeSet::new();
    for (key, current) in &plan.current {
        let action = action_by_id(work, current)?;
        if matches!(action["state"].as_str(), Some("failed" | "stopped")) {
            retry.insert(key.clone());
        }
    }
    if !retry.is_empty() {
        // Advancing the epoch also revokes the remaining unstarted assignments.
        return unfinished(work, plan);
    }
    let last = plan.assessments.last().ok_or("assessment_required")?;
    check(
        last["policyId"] == plan.policy_id && last["accepted"] == false,
        "no_current_deviation",
    )?;
    let history = actions(work)?;
    for id in last["rejected"].as_array().ok_or("invalid_assessment")? {
        let key = id.as_str().ok_or("invalid_step_id")?;
        let step = plan
            .steps
            .iter()
            .find(|s| s.step_id == key)
            .ok_or("missing_step")?;
        let assigned = plan.current.get(key).ok_or("missing_assignment")?;
        let action = action_by_id(work, assigned)?;
        check(action["state"] == "completed", "unresolved_action")?;
        let next = step
            .alternatives
            .iter()
            .find(|w| {
                !history.iter().any(|a| {
                    a["generation"] == plan.generation
                        && a["stepId"] == key
                        && a["agent"] == w.agent
                        && a["model"] == w.model
                        && a["state"] == "completed"
                })
            })
            .ok_or("no_authorized_replacement")?;
        plan.policy.insert(key.to_owned(), digest(next));
        retry.insert(key.to_owned());
    }
    check(!retry.is_empty(), "no_current_deviation")?;
    for step in &plan.steps {
        if step.depends_on.iter().any(|dep| retry.contains(dep)) {
            retry.insert(step.step_id.clone());
        }
    }
    Ok(retry)
}

fn unfinished(work: &Value, plan: &Plan) -> Result<BTreeSet<String>> {
    let mut pending = BTreeSet::new();
    for (key, current) in &plan.current {
        let action = action_by_id(work, current)?;
        if action["state"] != "completed" {
            pending.insert(key.clone());
        }
    }
    Ok(pending)
}

fn schedule(
    work: &Value,
    plan: &mut Plan,
    op: &str,
    selected: &BTreeSet<String>,
) -> Result<Vec<Value>> {
    let revision = number(work, "revision")?;
    let rev = if op == "rollback" {
        let head = evo::Head {
            policy: plan.policy(),
            generation: revision,
        };
        let prior = evo::Policy::baseline(&plan.contract, "baseline");
        let restored = head
            .rollback(prior, &plan.grant())
            .map_err(|_| "rollback_denied")?;
        plan.policy = restored.policy.rules;
        restored.generation
    } else {
        revision.checked_add(1).ok_or("revision_overflow")?
    };
    let parent = std::mem::take(&mut plan.policy_id);
    plan.policy_id = digest(&(
        &plan.work_id,
        plan.generation,
        rev,
        &plan.contract,
        &plan.steps,
        &plan.policy,
        &parent,
    ));
    let policy = plan.policy();
    plan.grant()
        .check_policy(&policy)
        .map_err(|_| "policy_not_authorized")?;
    let mut assignments = Vec::new();
    for step in &plan.steps {
        if !selected.contains(&step.step_id) {
            continue;
        }
        let next = plan.assignment(step, &policy, rev)?;
        plan.current
            .insert(step.step_id.clone(), text(&next, "id")?.to_owned());
        assignments.push(next);
    }
    plan.changes.push(
        json!({"operation":op,"policyId":plan.policy_id,"previous":parent,
        "revision":rev,"steps":selected,"basis":plan.assessments.last().map(|a|&a["binding"])}),
    );
    Ok(assignments)
}

/// `sourceCoordination` and `verifier` must be injected by the trusted host only.
pub fn change(work: &Value, op: &str, input: &Value, workspace: &Path) -> Result<Value> {
    check(work["stopped"] == false, "work_stopped")?;
    let existing = actions(work)?;
    check(
        !existing.iter().any(|a| {
            matches!(
                a["state"].as_str(),
                Some("running" | "acknowledging" | "proposed" | "stop_requested" | "unknown")
            )
        }),
        "unresolved_action",
    )?;
    let mut plan = match op {
        "plan" | "apply" => {
            check(
                !existing.iter().any(|a| {
                    a["coordinated"] != true
                        && !matches!(
                            a["state"].as_str(),
                            Some("completed" | "stopped" | "failed")
                        )
                }),
                "manual_assignment_active",
            )?;
            check(
                work["coordination"]["contract"] != contract(work),
                "already_planned",
            )?;
            let mut plan = initial(work, input)?;
            if op == "apply" {
                import(&mut plan, input)?;
            }
            plan
        }
        "assess" | "adjust" | "rollback" => state(work)?,
        _ => return Err("unknown_coordination_operation".into()),
    };
    let assignments = if op == "assess" {
        let review = assessment::verify(work, &plan, &input["verifier"], workspace)?;
        plan.assessments.push(review);
        Vec::new()
    } else {
        let selected = match op {
            "adjust" => adjust(work, &mut plan)?,
            "rollback" => {
                check(!plan.policy.is_empty(), "no_active_policy")?;

                unfinished(work, &plan)?
            }
            _ => plan.steps.iter().map(|s| s.step_id.clone()).collect(),
        };
        schedule(work, &mut plan, op, &selected)?
    };
    Ok(json!({"coordination":plan,"assignments":assignments}))
}

pub fn validate(work: &Value, op: &str, action: &Value) -> Result<()> {
    check(
        matches!(op, "assign" | "start"),
        "invalid_assignment_operation",
    )?;
    if work["coordination"].get("policyId").is_none() {
        return check(
            action["policyId"]
                .as_str()
                .is_none_or(|x| x.is_empty() || x == "manual"),
            "unrecognized_policy",
        );
    }
    let plan = state(work)?;
    let id = text(action, "stepId")?;
    let step = plan
        .steps
        .iter()
        .find(|s| s.step_id == id)
        .ok_or("not_planned")?;
    let rev = number(plan.changes.last().ok_or("missing_change")?, "revision")?;
    let expected = plan.assignment(step, &plan.policy(), rev)?;
    check(
        plan.current
            .get(id)
            .is_some_and(|current| action["id"] == *current),
        "stale_assignment",
    )?;
    for key in [
        "id",
        "stepId",
        "agent",
        "model",
        "step",
        "scope",
        "dependsOn",
        "assignmentRev",
        "policyId",
    ] {
        check(action[key] == expected[key], "assignment_changed")?;
    }
    if op == "start" {
        check(
            authorized(work, text(action, "id")?)? == action,
            "stale_assignment",
        )?;
    }
    Ok(())
}
