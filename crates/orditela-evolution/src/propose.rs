use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::{Error, Metrics, Outcome, Policy, Report, blank};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub id: String,
    pub scope: String,
    pub condition: String,
    pub channel: String,
    pub outcome: Outcome,
}

/// The split decision is learned from a rejected paired evaluation, not a
/// manually supplied flag. No winning channel crosses into the next round.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Proposer {
    split_from: Option<(String, String)>,
    feedback_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    base: Policy,
    generation: u64,
    policy: Policy,
    proposer: Proposer,
    training_ids: BTreeSet<String>,
    pub(super) channels: BTreeSet<String>,
    pub(super) conditions: BTreeSet<String>,
}

impl Proposal {
    pub fn base(&self) -> &Policy {
        &self.base
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn proposer(&self) -> &Proposer {
        &self.proposer
    }

    pub fn training_ids(&self) -> &BTreeSet<String> {
        &self.training_ids
    }
}

type Scores<'a> = BTreeMap<&'a str, Metrics>;

// Cross-multiply rates so unequal sample counts do not reward traffic volume.
fn compare(a: Metrics, b: Metrics) -> Ordering {
    let scale = |n: u64, m: u64| u128::from(n) * u128::from(m);
    scale(a.completed, b.total)
        .cmp(&scale(b.completed, a.total))
        .then_with(|| scale(b.invalid_attempts, a.total).cmp(&scale(a.invalid_attempts, b.total)))
}

fn winner<'a>(scores: &Scores<'a>) -> Option<&'a str> {
    let mut best = None;
    let mut unique = false;
    for (&channel, &metrics) in scores {
        match best.map(|(_, previous)| compare(metrics, previous)) {
            None | Some(Ordering::Greater) => {
                best = Some((channel, metrics));
                unique = true;
            }
            Some(Ordering::Equal) => unique = false,
            Some(Ordering::Less) => {}
        }
    }
    best.filter(|_| unique && scores.len() > 1)
        .map(|(channel, _)| channel)
}

impl Proposer {
    /// Version whose observed regression caused the model to split by condition.
    pub fn split_from(&self) -> Option<&str> {
        self.split_from
            .as_ref()
            .map(|(_, version)| version.as_str())
    }

    pub fn feedback_ids(&self) -> &BTreeSet<String> {
        &self.feedback_ids
    }

    pub fn propose(
        &self,
        base: &Policy,
        generation: u64,
        version: &str,
        training: &[Observation],
    ) -> Result<Proposal, Error> {
        if blank(&base.scope)
            || blank(&base.version)
            || blank(version)
            || version == base.version
            || base.parent.as_deref() == Some(version)
        {
            return Err(Error::InvalidInput);
        }
        if let Some((scope, source)) = &self.split_from {
            if scope != &base.scope {
                return Err(Error::WrongScope);
            }
            if source == version {
                return Err(Error::InvalidInput);
            }
        }

        let mut training_ids = BTreeSet::new();
        let mut pooled = Scores::new();
        let mut grouped = BTreeMap::<&str, Scores>::new();
        for item in training {
            if item.scope != base.scope {
                return Err(Error::WrongScope);
            }
            if blank(&item.id) || blank(&item.condition) || blank(&item.channel) {
                return Err(Error::InvalidInput);
            }
            if self.feedback_ids.contains(&item.id) || !training_ids.insert(item.id.clone()) {
                return Err(Error::DuplicateCase);
            }
            item.outcome.validate()?;
            pooled
                .entry(&item.channel)
                .or_default()
                .record(item.outcome)?;
            grouped
                .entry(&item.condition)
                .or_default()
                .entry(&item.channel)
                .or_default()
                .record(item.outcome)?;
        }

        let global = winner(&pooled);
        let mut policy = base.clone();
        let conditions = grouped.keys().map(|key| (*key).to_owned()).collect();
        let channels = pooled.keys().map(|key| (*key).to_owned()).collect();
        for (condition, scores) in grouped {
            // Even the pooled model must not affect unseen conditions.
            let choice = if self.split_from.is_some() {
                winner(&scores)
            } else {
                global.filter(|c| scores.contains_key(c) && scores.len() > 1)
            };
            if let Some(channel) = choice {
                policy.rules.insert(condition.into(), channel.into());
            }
        }
        if policy.rules == base.rules {
            return Err(Error::InsufficientEvidence);
        }
        policy.version = version.into();
        policy.parent = Some(base.version.clone());
        Ok(Proposal {
            base: base.clone(),
            generation,
            policy,
            proposer: self.clone(),
            training_ids,
            channels,
            conditions,
        })
    }

    pub fn learn(&self, report: &Report) -> Result<Self, Error> {
        if report.proposal().proposer() != self {
            return Err(Error::Stale);
        }
        if self.split_from.is_some()
            || !report
                .trials()
                .iter()
                .any(|trial| trial.regressed() && trial.baseline.channel != trial.candidate.channel)
        {
            return Ok(self.clone());
        }
        let policy = report.proposal().policy();
        Ok(Self {
            split_from: Some((policy.scope.clone(), policy.version.clone())),
            feedback_ids: report.trials().iter().map(|t| t.case.id.clone()).collect(),
        })
    }
}
