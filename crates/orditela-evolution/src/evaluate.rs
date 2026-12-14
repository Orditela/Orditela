use std::collections::BTreeSet;

use crate::{Error, Metrics, Outcome, Policy, Proposal, blank};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Case {
    pub id: String,
    pub scope: String,
    pub condition: String,
    pub eligible: Vec<String>,
    pub protected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Run {
    pub id: String,
    pub scope: String,
    pub version: String,
    pub channel: String,
    pub outcome: Outcome,
}

impl Run {
    fn verify(&self, case: &Case, policy: &Policy) -> Result<(), Error> {
        if self.id != case.id
            || self.scope != policy.scope
            || self.version != policy.version
            || policy.select(&case.condition, &case.eligible) != Some(self.channel.as_str())
        {
            return Err(Error::MismatchedRun);
        }
        self.outcome.validate()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trial {
    pub case: Case,
    pub baseline: Run,
    pub candidate: Run,
}

impl Trial {
    pub fn regressed(&self) -> bool {
        let old = self.baseline.outcome;
        let new = self.candidate.outcome;
        (old.completed && !new.completed)
            || (self.case.protected && new.invalid_attempts > old.invalid_attempts)
    }
}

/// Issued only by `evaluate`. The candidate cannot supply scores or substitute
/// a different policy between evaluation and approval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    proposal: Proposal,
    trials: Vec<Trial>,
    baseline: Metrics,
    candidate: Metrics,
    passed: bool,
}

impl Report {
    pub fn proposal(&self) -> &Proposal {
        &self.proposal
    }

    pub fn trials(&self) -> &[Trial] {
        &self.trials
    }

    pub fn baseline(&self) -> Metrics {
        self.baseline
    }

    pub fn candidate(&self) -> Metrics {
        self.candidate
    }

    pub fn passed(&self) -> bool {
        self.passed
    }
}

/// Evaluate a frozen proposal with trusted host observations. The host must
/// isolate both arms and obtain actual write counts independently of the agent.
pub fn evaluate(
    proposal: &Proposal,
    cases: &[Case],
    mut run: impl FnMut(&Case, &Policy) -> Result<Run, Error>,
) -> Result<Report, Error> {
    let base = proposal.base();
    let policy = proposal.policy();
    let mut uncovered: BTreeSet<_> = policy
        .rules
        .iter()
        .filter(|(key, value)| base.rules.get(*key) != Some(*value))
        .map(|(key, _)| key)
        .collect();
    let mut ids = BTreeSet::new();
    for case in cases {
        if case.scope != policy.scope {
            return Err(Error::WrongScope);
        }
        if blank(&case.id)
            || blank(&case.condition)
            || case.eligible.is_empty()
            || case.eligible.iter().any(|s| blank(s))
            || case.eligible.iter().collect::<BTreeSet<_>>().len() != case.eligible.len()
        {
            return Err(Error::InvalidInput);
        }
        if !ids.insert(&case.id)
            || proposal.training_ids().contains(&case.id)
            || proposal.proposer().feedback_ids().contains(&case.id)
        {
            return Err(Error::DuplicateCase);
        }
        if case.eligible.len() > 1
            && policy
                .rules
                .get(&case.condition)
                .is_some_and(|channel| case.eligible.contains(channel))
        {
            uncovered.remove(&case.condition);
        }
    }
    if cases.is_empty() || !uncovered.is_empty() {
        return Err(Error::InsufficientEvidence);
    }

    let mut baseline = Metrics::default();
    let mut candidate = Metrics::default();
    let mut trials = Vec::with_capacity(cases.len());
    for case in cases {
        let old = run(case, base)?;
        old.verify(case, base)?;
        let new = run(case, policy)?;
        new.verify(case, policy)?;
        baseline.record(old.outcome)?;
        candidate.record(new.outcome)?;
        trials.push(Trial {
            case: case.clone(),
            baseline: old,
            candidate: new,
        });
    }
    // A gain from rerunning exactly the same channel is not a ranking gain.
    let passed = !trials.iter().any(Trial::regressed)
        && trials.iter().all(|trial| {
            trial.baseline.channel != trial.candidate.channel
                || trial.baseline.outcome == trial.candidate.outcome
        })
        && (candidate.completed > baseline.completed
            || (candidate.completed == baseline.completed
                && candidate.invalid_attempts < baseline.invalid_attempts));
    Ok(Report {
        proposal: proposal.clone(),
        trials,
        baseline,
        candidate,
        passed,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Head {
    pub policy: Policy,
    pub generation: u64,
}

/// Host preauthorization for automatic ranking changes, not permission to run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub scope: String,
    pub channels: BTreeSet<String>,
    pub conditions: BTreeSet<String>,
}

impl Grant {
    /// Checks current authority, not evidence of improvement or permission to execute.
    pub fn check_policy(&self, policy: &Policy) -> Result<(), Error> {
        if policy.scope != self.scope {
            return Err(Error::WrongScope);
        }
        if policy
            .rules
            .iter()
            .any(|(key, value)| !self.conditions.contains(key) || !self.channels.contains(value))
            || policy
                .preferred
                .as_ref()
                .is_some_and(|value| !self.channels.contains(value))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

impl Head {
    fn advance(&self, policy: Policy) -> Result<Self, Error> {
        Ok(Self {
            policy,
            generation: self.generation.checked_add(1).ok_or(Error::Overflow)?,
        })
    }

    /// The host must resolve `prior` from its approved history, never from request data.
    pub fn rollback(&self, prior: Policy, grant: &Grant) -> Result<Self, Error> {
        if self.policy.scope != prior.scope {
            return Err(Error::WrongScope);
        }
        grant.check_policy(&prior)?;
        if prior.version == self.policy.version {
            return Err(Error::Stale);
        }
        self.advance(prior)
    }
}

/// Pure transition. The host must check current authority and atomically
/// persist the new head, unique version and evidence against `current`.
/// Rollback must also advance the generation to invalidate old reports.
pub fn approve(current: &Head, report: &Report, grant: &Grant) -> Result<Head, Error> {
    let proposal = report.proposal();
    if current.generation != proposal.generation() || &current.policy != proposal.base() {
        return Err(Error::Stale);
    }
    if grant.scope != current.policy.scope {
        return Err(Error::WrongScope);
    }
    if !report.passed() {
        return Err(Error::NotImproved);
    }
    if !proposal.channels.is_subset(&grant.channels)
        || !proposal.conditions.is_subset(&grant.conditions)
        || report.trials.iter().any(|trial| {
            !grant.conditions.contains(&trial.case.condition)
                || !trial
                    .case
                    .eligible
                    .iter()
                    .all(|c| grant.channels.contains(c))
        })
    {
        return Err(Error::Denied);
    }
    current.advance(proposal.policy().clone())
}
