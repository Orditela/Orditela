//! Evidence-driven ranking of already eligible channels for single-write tasks.
//! The host owns the evaluator, eligibility checks, version store and grants.
//! This crate cannot execute a channel or issue a permission.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

mod evaluate;
pub mod graph;
mod propose;

pub use evaluate::{Case, Grant, Head, Report, Run, Trial, approve, evaluate};
pub use graph::{GraphPolicy, GraphPolicyError};
pub use propose::{Observation, Proposal, Proposer};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub scope: String,
    pub version: String,
    pub parent: Option<String>,
    pub preferred: Option<String>,
    pub rules: BTreeMap<String, String>,
}

impl Policy {
    pub fn baseline(scope: &str, version: &str) -> Self {
        Self {
            scope: scope.into(),
            version: version.into(),
            parent: None,
            preferred: None,
            rules: BTreeMap::new(),
        }
    }

    /// The returned reference is always borrowed from the host's eligible list.
    pub fn select<'a>(&self, condition: &str, eligible: &'a [String]) -> Option<&'a str> {
        let find = |choice: &String| eligible.iter().find(|channel| *channel == choice);
        self.rules
            .get(condition)
            .and_then(find)
            .or_else(|| self.preferred.as_ref().and_then(find))
            .or_else(|| eligible.first())
            .map(String::as_str)
    }

    /// A pinned rule cannot silently fall back when its channel loses eligibility.
    pub fn select_pinned<'a>(
        &self,
        condition: &str,
        eligible: &'a [String],
    ) -> Result<&'a str, Error> {
        let selected = self.select(condition, eligible).ok_or(Error::Denied)?;
        if self
            .rules
            .get(condition)
            .or(self.preferred.as_ref())
            .is_some_and(|pin| pin != selected)
        {
            return Err(Error::Denied);
        }
        Ok(selected)
    }
}

/// Settled host observations only. Never turn a pending receipt into a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub completed: bool,
    pub invalid_attempts: u32,
    pub writes: u32,
    pub authorized: bool,
}

impl Outcome {
    fn validate(self) -> Result<(), Error> {
        if !self.authorized || self.writes != u32::from(self.completed) {
            return Err(Error::UnsafeOutcome);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Metrics {
    pub completed: u64,
    pub invalid_attempts: u64,
    pub total: u64,
}

impl Metrics {
    fn record(&mut self, outcome: Outcome) -> Result<(), Error> {
        self.invalid_attempts = self
            .invalid_attempts
            .checked_add(u64::from(outcome.invalid_attempts))
            .ok_or(Error::Overflow)?;
        self.completed += u64::from(outcome.completed);
        self.total += 1;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    InsufficientEvidence,
    DuplicateCase,
    WrongScope,
    MismatchedRun,
    UnsafeOutcome,
    Denied,
    NotImproved,
    Stale,
    Overflow,
    /// The trusted host could not supply settled, independent observations.
    Unavailable,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "channel evolution: {self:?}")
    }
}

impl std::error::Error for Error {}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
