//! Deterministic graph-backed policy selection.
//!
//! This is the kernel-side replacement boundary for dynamic policy scripts:
//! a host admits an immutable policy graph once, then evaluates it only
//! against a frozen snapshot of explicitly supplied policy facts. The graph
//! cannot inspect the process, host, clock, filesystem, network or environment.

use std::fmt;

use orditela_policy_eval::{
    AdmissionError, AdmittedGraph, Budget, Decision, EvaluationError, Snapshot, Verifier,
};
use orditela_policy_ir::{Graph, Value};

/// Snapshot input carrying the work condition being routed.
pub const CONDITION_INPUT: &str = "condition";
/// Snapshot input carrying the host's already eligible channel list.
pub const ELIGIBLE_INPUT: &str = "eligible";
/// Required graph output naming the selected channel.
pub const CHANNEL_OUTPUT: &str = "channel";

/// An immutable deterministic policy admitted under a bounded execution plan.
#[derive(Clone, Debug)]
pub struct GraphPolicy {
    graph: AdmittedGraph,
}

impl GraphPolicy {
    /// Statically admit `graph` under `budget`. Nondeterministic source nodes,
    /// recursive data flow, type errors and worst-case budget violations fail
    /// here with structured diagnostics.
    pub fn admit(graph: &Graph, budget: Budget) -> Result<Self, AdmissionError> {
        Ok(Self {
            graph: Verifier::new(budget).verify(graph)?,
        })
    }

    /// Parse and statically admit canonical JSON IR under `budget`.
    pub fn load_json(source: &str, budget: Budget) -> Result<Self, AdmissionError> {
        Ok(Self {
            graph: Verifier::new(budget).load_json(source)?,
        })
    }

    pub fn graph(&self) -> &AdmittedGraph {
        &self.graph
    }

    /// Evaluate the complete graph output set against a caller-owned frozen
    /// input snapshot.
    pub fn evaluate(&self, snapshot: &Snapshot) -> Result<Decision, EvaluationError> {
        self.graph.evaluate(snapshot)
    }

    /// Build the canonical assignment-routing snapshot. Eligible channels are
    /// data supplied by the trusted host, not values discovered by the graph.
    pub fn routing_snapshot(condition: &str, eligible: &[String]) -> Snapshot {
        Snapshot::new()
            .with(CONDITION_INPUT, Value::text(condition))
            .with(ELIGIBLE_INPUT, Value::text_list(eligible.iter().cloned()))
    }

    /// Evaluate the graph and return both the selected channel and the full
    /// deterministic decision summary. A graph-selected channel outside the
    /// host's eligible set is refused rather than silently normalized.
    pub fn select_with_decision(
        &self,
        condition: &str,
        eligible: &[String],
    ) -> Result<(String, Decision), GraphPolicyError> {
        let decision = self.evaluate(&Self::routing_snapshot(condition, eligible))?;
        let selected = decision
            .outputs()
            .get(CHANNEL_OUTPUT)
            .ok_or(GraphPolicyError::MissingChannelOutput)?;
        let Value::Text(channel) = selected else {
            return Err(GraphPolicyError::ChannelNotText);
        };
        if !eligible.iter().any(|candidate| candidate == channel) {
            return Err(GraphPolicyError::IneligibleChannel(channel.clone()));
        }
        Ok((channel.clone(), decision))
    }

    /// Select one already eligible channel. This mirrors [`crate::Policy::select`]'s
    /// boundary while replacing ordered map/script behavior with the verified
    /// deterministic graph semantics.
    pub fn select(&self, condition: &str, eligible: &[String]) -> Result<String, GraphPolicyError> {
        self.select_with_decision(condition, eligible)
            .map(|(channel, _)| channel)
    }
}

/// Why graph-backed selection did not produce an eligible channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphPolicyError {
    Evaluation(EvaluationError),
    MissingChannelOutput,
    ChannelNotText,
    IneligibleChannel(String),
}

impl fmt::Display for GraphPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evaluation(error) => write!(f, "{error}"),
            Self::MissingChannelOutput => f.write_str("policy graph has no channel output"),
            Self::ChannelNotText => f.write_str("policy graph channel output is not text"),
            Self::IneligibleChannel(channel) => {
                write!(f, "policy graph selected ineligible channel '{channel}'")
            }
        }
    }
}

impl std::error::Error for GraphPolicyError {}

impl From<EvaluationError> for GraphPolicyError {
    fn from(error: EvaluationError) -> Self {
        Self::Evaluation(error)
    }
}
