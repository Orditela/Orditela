//! eBPF-style static admission and deterministic evaluation for Orditela IR.
//!
//! A graph is verified before it becomes evaluable. Verification proves a
//! finite topological execution plan, rejects ambient/nondeterministic source
//! nodes, checks types and derives conservative step, depth and memory bounds.
//! Evaluation then consumes only a caller-supplied immutable snapshot. No code
//! in this crate reads the environment, filesystem, clock, network or host
//! entropy.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use orditela_policy_ir::{Graph, IR_VERSION, InputSpec, NodeId, Op, Type, Value};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

/// Default build-class step budget. It is deliberately small enough for use
/// in command admission paths while still allowing realistic routing graphs.
pub const BUILD_CLASS_STEPS: u64 = 4_096;
/// Default build-class logical memory budget.
pub const BUILD_CLASS_MEMORY_BYTES: u64 = 1024 * 1024;
/// Default maximum dependency-chain depth.
pub const BUILD_CLASS_DEPTH: u64 = 512;

/// Bounded execution budget for admission and evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub max_steps: u64,
    pub max_memory_bytes: u64,
    pub max_depth: u64,
}

impl Budget {
    pub const fn new(max_steps: u64, max_memory_bytes: u64, max_depth: u64) -> Self {
        Self {
            max_steps,
            max_memory_bytes,
            max_depth,
        }
    }

    /// The default deterministic budget intended for build/policy admission.
    pub const fn build_class() -> Self {
        Self::new(
            BUILD_CLASS_STEPS,
            BUILD_CLASS_MEMORY_BYTES,
            BUILD_CLASS_DEPTH,
        )
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::build_class()
    }
}

/// Stable machine-readable diagnostic code.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    InvalidIr,
    UnsupportedVersion,
    InvalidBudget,
    InvalidInputSpec,
    UnknownNode,
    UnknownInput,
    MissingKey,
    TypeMismatch,
    NondeterministicInput,
    RecursionBoundExceeded,
    DepthBudgetExceeded,
    StepBudgetExceeded,
    MemoryBudgetExceeded,
    MissingInput,
    ExtraneousInput,
    InputTooLarge,
    EmptyInput,
    IndexOutOfBounds,
}

impl DiagnosticCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidIr => "invalid_ir",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidBudget => "invalid_budget",
            Self::InvalidInputSpec => "invalid_input_spec",
            Self::UnknownNode => "unknown_node",
            Self::UnknownInput => "unknown_input",
            Self::MissingKey => "missing_key",
            Self::TypeMismatch => "type_mismatch",
            Self::NondeterministicInput => "nondeterministic_input",
            Self::RecursionBoundExceeded => "recursion_bound_exceeded",
            Self::DepthBudgetExceeded => "depth_budget_exceeded",
            Self::StepBudgetExceeded => "step_budget_exceeded",
            Self::MemoryBudgetExceeded => "memory_budget_exceeded",
            Self::MissingInput => "missing_input",
            Self::ExtraneousInput => "extraneous_input",
            Self::InputTooLarge => "input_too_large",
            Self::EmptyInput => "empty_input",
            Self::IndexOutOfBounds => "index_out_of_bounds",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One structured verifier or evaluator diagnostic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<NodeId>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<u64>,
}

impl Diagnostic {
    pub fn new(code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self {
            code,
            node: None,
            message: message.into(),
            limit: None,
            actual: None,
        }
    }

    pub fn at(mut self, node: impl Into<NodeId>) -> Self {
        self.node = Some(node.into());
        self
    }

    pub fn bounds(mut self, limit: u64, actual: u64) -> Self {
        self.limit = Some(limit);
        self.actual = Some(actual);
        self
    }
}

/// Admission refusal. Diagnostics are ordered deterministically.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionError {
    diagnostics: Vec<Diagnostic>,
}

impl AdmissionError {
    fn new(mut diagnostics: Vec<Diagnostic>) -> Self {
        diagnostics.sort_by(|left, right| {
            left.code
                .cmp(&right.code)
                .then_with(|| left.node.cmp(&right.node))
                .then_with(|| left.message.cmp(&right.message))
        });
        Self { diagnostics }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn into_diagnostics(self) -> Vec<Diagnostic> {
        self.diagnostics
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let codes: Vec<_> = self
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect();
        write!(f, "policy graph admission refused: {}", codes.join(","))
    }
}

impl std::error::Error for AdmissionError {}

/// Evaluation failure. Evaluation remains deterministic: the same graph and
/// input snapshot produce the same failure diagnostic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationError {
    diagnostic: Diagnostic,
}

impl EvaluationError {
    fn new(diagnostic: Diagnostic) -> Self {
        Self { diagnostic }
    }

    pub fn diagnostic(&self) -> &Diagnostic {
        &self.diagnostic
    }
}

impl fmt::Display for EvaluationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "policy graph evaluation refused: {}: {}",
            self.diagnostic.code, self.diagnostic.message
        )
    }
}

impl std::error::Error for EvaluationError {}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn saturating_add_many(values: impl IntoIterator<Item = u64>) -> u64 {
    values.into_iter().fold(0u64, u64::saturating_add)
}

fn input_allowance(spec: &InputSpec) -> u128 {
    64u128.saturating_add(u128::from(spec.max_bytes))
}

fn type_logical_memory_bound(ty: &Type, data_bound: u128) -> u128 {
    match ty {
        Type::Null | Type::Bool | Type::Int => 16,
        Type::Text | Type::Any | Type::List(_) | Type::Record(_) => {
            32u128.saturating_add(data_bound)
        }
    }
}

fn materialized_value_bound(ty: &Type, data_bound: u128) -> u128 {
    16u128.saturating_add(type_logical_memory_bound(ty, data_bound))
}

fn value_matches_type(value: &Value, ty: &Type) -> bool {
    match (value, ty) {
        (_, Type::Any) => true,
        (Value::Null, Type::Null)
        | (Value::Bool(_), Type::Bool)
        | (Value::Int(_), Type::Int)
        | (Value::Text(_), Type::Text) => true,
        (Value::List(values), Type::List(element)) => values
            .iter()
            .all(|value| value_matches_type(value, element)),
        (Value::Record(actual), Type::Record(expected)) => {
            actual.len() == expected.len()
                && actual.iter().all(|(key, value)| {
                    expected
                        .get(key)
                        .is_some_and(|ty| value_matches_type(value, ty))
                })
        }
        _ => false,
    }
}

fn type_name(ty: &Type) -> &'static str {
    match ty {
        Type::Null => "null",
        Type::Bool => "bool",
        Type::Int => "int",
        Type::Text => "text",
        Type::Any => "any",
        Type::List(_) => "list",
        Type::Record(_) => "record",
    }
}

/// Static execution plan produced by verification. The order is topological
/// and deterministic because node identifiers are processed in sorted order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    order: Vec<NodeId>,
    depth: u64,
    steps: u64,
    structural_memory: u64,
    required_memory: u64,
}

impl Plan {
    pub fn order(&self) -> &[NodeId] {
        &self.order
    }

    pub fn depth(&self) -> u64 {
        self.depth
    }

    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Conservative worst-case logical memory needed by one evaluation.
    pub fn required_memory(&self) -> u64 {
        self.required_memory
    }
}

/// A graph that passed static admission. The constructor is private so an
/// instance cannot be minted without the verifier.
#[derive(Clone, Debug)]
pub struct AdmittedGraph {
    graph: Graph,
    budget: Budget,
    plan: Plan,
    fingerprint: String,
}

impl AdmittedGraph {
    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    pub fn budget(&self) -> Budget {
        self.budget
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Lowercase SHA-256 hex digest of canonical graph IR bytes.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Deterministically evaluate all declared outputs against one immutable
    /// input snapshot.
    pub fn evaluate(&self, snapshot: &Snapshot) -> Result<Decision, EvaluationError> {
        evaluate_verified(self, snapshot)
    }
}

/// Caller-supplied immutable input values. Construction order is irrelevant;
/// values are stored in sorted-key order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    values: BTreeMap<String, Value>,
}

impl Snapshot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, value: Value) -> &mut Self {
        self.values.insert(name.into(), value);
        self
    }

    pub fn with(mut self, name: impl Into<String>, value: Value) -> Self {
        self.insert(name, value);
        self
    }

    pub fn values(&self) -> &BTreeMap<String, Value> {
        &self.values
    }
}

impl<const N: usize> From<[(String, Value); N]> for Snapshot {
    fn from(values: [(String, Value); N]) -> Self {
        Self {
            values: values.into_iter().collect(),
        }
    }
}

/// The deterministic result of one evaluation. `steps` and
/// `peak_memory_bytes` are logical, specification-defined accounting values;
/// unlike allocator or RSS measurements they are stable across platforms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    outputs: BTreeMap<String, Value>,
    steps: u64,
    peak_memory_bytes: u64,
    digest: String,
}

impl Decision {
    pub fn outputs(&self) -> &BTreeMap<String, Value> {
        &self.outputs
    }

    pub fn steps(&self) -> u64 {
        self.steps
    }

    pub fn peak_memory_bytes(&self) -> u64 {
        self.peak_memory_bytes
    }

    /// Lowercase SHA-256 hex digest over the graph fingerprint and a canonical
    /// binary encoding of the output map.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Stable JSON representation suitable for cross-platform conformance
    /// comparisons.
    pub fn canonical_json(&self) -> String {
        #[derive(Serialize)]
        struct Canonical<'a> {
            digest: &'a str,
            outputs: &'a BTreeMap<String, Value>,
            peak_memory_bytes: u64,
            steps: u64,
        }
        serde_json::to_string(&Canonical {
            digest: &self.digest,
            outputs: &self.outputs,
            peak_memory_bytes: self.peak_memory_bytes,
            steps: self.steps,
        })
        .expect("decision values are always serializable")
    }
}

fn shape_error(message: impl Into<String>) -> AdmissionError {
    AdmissionError::new(vec![Diagnostic::new(DiagnosticCode::InvalidIr, message)])
}

fn validate_node_shape(id: &str, node: &serde_json::Value) -> Result<(), AdmissionError> {
    let Some(object) = node.as_object() else {
        return Err(shape_error(format!("node '{id}' must be a JSON object")));
    };
    let Some(op) = object.get("op").and_then(serde_json::Value::as_str) else {
        return Err(shape_error(format!("node '{id}' is missing a string op")));
    };
    let allowed: &[&str] = match op {
        "input" => &["op", "input"],
        "const" => &["op", "value"],
        "not" | "first" | "len" => &["op", "input"],
        "and" | "or" => &["op", "inputs"],
        "eq" | "ne" | "lt" | "le" | "gt" | "ge" => &["op", "left", "right"],
        "if" => &["op", "cond", "then", "else"],
        "index" => &["op", "input", "index"],
        "get" => &["op", "input", "key"],
        "env" => &["op", "name"],
        "time" | "random" | "host" => &["op"],
        _ => {
            return Err(shape_error(format!(
                "node '{id}' uses unknown operation '{op}'"
            )));
        }
    };
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(shape_error(format!(
            "node '{id}' has unknown field '{key}' for operation '{op}'"
        )));
    }
    Ok(())
}

/// Validate operation-field shape before serde materially drops unknown keys.
/// Semantic admission still happens in `verify`; this is only the strict JSON
/// envelope for externally supplied policy text.
fn validate_json_shape(json: &serde_json::Value) -> Result<(), AdmissionError> {
    let Some(root) = json.as_object() else {
        return Err(shape_error("graph IR root must be a JSON object"));
    };
    for key in root.keys() {
        if !matches!(key.as_str(), "version" | "inputs" | "nodes" | "outputs") {
            return Err(shape_error(format!(
                "graph IR has unknown top-level field '{key}'"
            )));
        }
    }
    if let Some(inputs) = root.get("inputs") {
        let Some(inputs) = inputs.as_object() else {
            return Err(shape_error("graph IR inputs must be an object"));
        };
        for (name, spec) in inputs {
            let Some(spec) = spec.as_object() else {
                return Err(shape_error(format!("input '{name}' must be an object")));
            };
            for key in spec.keys() {
                if key != "type" && key != "max_bytes" {
                    return Err(shape_error(format!(
                        "input '{name}' has unknown field '{key}'"
                    )));
                }
            }
        }
    }
    if let Some(nodes) = root.get("nodes") {
        let Some(nodes) = nodes.as_object() else {
            return Err(shape_error("graph IR nodes must be an object"));
        };
        for (id, node) in nodes {
            validate_node_shape(id, node)?;
        }
    }
    if let Some(outputs) = root.get("outputs")
        && !outputs.is_object()
    {
        return Err(shape_error("graph IR outputs must be an object"));
    }
    Ok(())
}

/// Static verifier. It is pure and deterministic; verification performs no
/// host probing and does not depend on map iteration randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct Verifier {
    budget: Budget,
}

impl Verifier {
    pub fn new(budget: Budget) -> Self {
        Self { budget }
    }

    pub fn budget(&self) -> Budget {
        self.budget
    }

    /// Parse and statically admit one JSON graph. Malformed JSON receives the
    /// same structured admission surface as semantic refusals.
    pub fn load_json(&self, source: &str) -> Result<AdmittedGraph, AdmissionError> {
        let json: serde_json::Value = serde_json::from_str(source).map_err(|error| {
            AdmissionError::new(vec![Diagnostic::new(
                DiagnosticCode::InvalidIr,
                format!("invalid graph JSON: {error}"),
            )])
        })?;
        validate_json_shape(&json)?;
        let graph: Graph = serde_json::from_value(json).map_err(|error| {
            AdmissionError::new(vec![Diagnostic::new(
                DiagnosticCode::InvalidIr,
                format!("invalid graph IR shape: {error}"),
            )])
        })?;
        self.verify(&graph)
    }

    /// Statically verify `graph` and return its deterministic fast path.
    pub fn verify(&self, graph: &Graph) -> Result<AdmittedGraph, AdmissionError> {
        let mut diagnostics = Vec::new();
        if self.budget.max_steps == 0
            || self.budget.max_memory_bytes == 0
            || self.budget.max_depth == 0
        {
            diagnostics.push(Diagnostic::new(
                DiagnosticCode::InvalidBudget,
                "step, memory and depth budgets must all be non-zero",
            ));
            return Err(AdmissionError::new(diagnostics));
        }
        if graph.version != IR_VERSION {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::UnsupportedVersion,
                    "unsupported policy graph IR version",
                )
                .bounds(IR_VERSION.into(), graph.version.into()),
            );
        }
        if graph.nodes.is_empty() || graph.outputs.is_empty() {
            diagnostics.push(Diagnostic::new(
                DiagnosticCode::InvalidIr,
                "a policy graph must contain at least one node and one output",
            ));
        }

        for (name, spec) in &graph.inputs {
            if name.trim().is_empty() || spec.max_bytes == 0 {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::InvalidInputSpec,
                        "input names must be non-empty and max_bytes must be non-zero",
                    )
                    .at(name.clone()),
                );
            }
        }

        for (id, node) in &graph.nodes {
            if id.trim().is_empty() {
                diagnostics.push(
                    Diagnostic::new(DiagnosticCode::InvalidIr, "node id must be non-empty")
                        .at(id.clone()),
                );
            }
            if node.op.is_nondeterministic_source() {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::NondeterministicInput,
                        "ambient environment, host, clock and randomness probes are not admissible",
                    )
                    .at(id.clone()),
                );
            }
            match &node.op {
                Op::Input { input } if !graph.inputs.contains_key(input) => diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::UnknownInput,
                        format!("input node references undeclared input '{input}'"),
                    )
                    .at(id.clone()),
                ),
                Op::And { inputs } | Op::Or { inputs } if inputs.is_empty() => diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::InvalidIr,
                        "boolean composition requires at least one input",
                    )
                    .at(id.clone()),
                ),
                _ => {}
            }
            for dependency in node.op.dependencies() {
                if !graph.nodes.contains_key(dependency) {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagnosticCode::UnknownNode,
                            format!("node references missing dependency '{dependency}'"),
                        )
                        .at(id.clone()),
                    );
                }
            }
        }
        for (output, target) in &graph.outputs {
            if output.trim().is_empty() {
                diagnostics.push(Diagnostic::new(
                    DiagnosticCode::InvalidIr,
                    "output names must be non-empty",
                ));
            }
            if !graph.nodes.contains_key(target) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::UnknownNode,
                        format!("output references missing node '{target}'"),
                    )
                    .at(target.clone()),
                );
            }
        }
        if !diagnostics.is_empty() {
            return Err(AdmissionError::new(diagnostics));
        }

        let (order, depth) = match topological_order(graph) {
            Ok(plan) => plan,
            Err(node) => {
                return Err(AdmissionError::new(vec![
                    Diagnostic::new(
                        DiagnosticCode::RecursionBoundExceeded,
                        "cyclic data flow requires recursive re-evaluation and is outside the bounded recursion budget",
                    )
                    .bounds(self.budget.max_depth, self.budget.max_depth.saturating_add(1))
                    .at(node),
                ]));
            }
        };
        if depth > self.budget.max_depth {
            return Err(AdmissionError::new(vec![
                Diagnostic::new(
                    DiagnosticCode::DepthBudgetExceeded,
                    "dependency chain exceeds the static depth budget",
                )
                .bounds(self.budget.max_depth, depth),
            ]));
        }

        let types = match check_types(graph, &order) {
            Ok(types) => types,
            Err(diagnostic) => return Err(AdmissionError::new(vec![diagnostic])),
        };

        let steps = saturating_add_many(
            graph
                .nodes
                .values()
                .map(|node| node.op.step_cost())
                .chain([graph.outputs.len() as u64]),
        );
        if steps > self.budget.max_steps {
            return Err(AdmissionError::new(vec![
                Diagnostic::new(
                    DiagnosticCode::StepBudgetExceeded,
                    "static worst-case instruction steps exceed the admission budget",
                )
                .bounds(self.budget.max_steps, steps),
            ]));
        }

        let input_bound = graph
            .inputs
            .values()
            .map(input_allowance)
            .fold(0u128, u128::saturating_add);
        let constant_bound = graph.nodes.values().fold(0u128, |total, node| {
            total.saturating_add(u128::from(node.op.embedded_memory()))
        });
        let data_bound = input_bound.saturating_add(constant_bound);
        let structural_memory = graph_memory(graph);
        let type_of = |id: &NodeId| types.get(id).unwrap_or(&Type::Any);
        let cache_bound = order.iter().fold(0u128, |total, id| {
            total.saturating_add(materialized_value_bound(type_of(id), data_bound))
        });
        // Each output clones one cached node value into the decision summary.
        // Account for cache entries and output copies separately: every copy
        // carries the fixed materialization cost in addition to its payload.
        let output_bound = graph.outputs.values().fold(0u128, |total, target| {
            total.saturating_add(materialized_value_bound(type_of(target), data_bound))
        });
        let required_memory_wide = u128::from(structural_memory)
            .saturating_add(input_bound)
            .saturating_add(cache_bound)
            .saturating_add(output_bound);
        if required_memory_wide > u128::from(self.budget.max_memory_bytes) {
            return Err(AdmissionError::new(vec![
                Diagnostic::new(
                    DiagnosticCode::MemoryBudgetExceeded,
                    "static worst-case logical memory exceeds the admission budget",
                )
                .bounds(
                    self.budget.max_memory_bytes,
                    u64::try_from(required_memory_wide).unwrap_or(u64::MAX),
                ),
            ]));
        }
        let required_memory = u64::try_from(required_memory_wide)
            .expect("an admitted memory bound fits in the memory budget type");

        Ok(AdmittedGraph {
            fingerprint: sha256_hex(&graph.canonical_bytes()),
            graph: graph.clone(),
            budget: self.budget,
            plan: Plan {
                order,
                depth,
                steps,
                structural_memory,
                required_memory,
            },
        })
    }
}

/// Convenience wrapper around `Verifier::new(budget).load_json(source)`.
pub fn load_json(source: &str, budget: Budget) -> Result<AdmittedGraph, AdmissionError> {
    Verifier::new(budget).load_json(source)
}

/// Convenience wrapper around `Verifier::new(budget).verify(graph)`.
pub fn admit(graph: &Graph, budget: Budget) -> Result<AdmittedGraph, AdmissionError> {
    Verifier::new(budget).verify(graph)
}

fn graph_memory(graph: &Graph) -> u64 {
    let inputs = graph.inputs.iter().fold(0u64, |total, (name, spec)| {
        total
            .saturating_add(48)
            .saturating_add(name.len() as u64)
            .saturating_add(input_allowance(spec).min(128) as u64)
    });
    let nodes = graph.nodes.iter().fold(0u64, |total, (id, node)| {
        total
            .saturating_add(96)
            .saturating_add(id.len() as u64)
            .saturating_add(node.op.embedded_memory())
    });
    let outputs = graph.outputs.iter().fold(0u64, |total, (name, target)| {
        total
            .saturating_add(48)
            .saturating_add(name.len() as u64)
            .saturating_add(target.len() as u64)
    });
    128u64
        .saturating_add(inputs)
        .saturating_add(nodes)
        .saturating_add(outputs)
}

fn topological_order(graph: &Graph) -> Result<(Vec<NodeId>, u64), NodeId> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, node) in &graph.nodes {
        let dependencies = node.op.dependencies();
        indegree.insert(id, dependencies.len());
        for dependency in dependencies {
            dependents.entry(dependency).or_default().push(id);
        }
    }
    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(id, degree)| (*degree == 0).then_some(*id))
        .collect();
    let mut order = Vec::with_capacity(graph.nodes.len());
    let mut depths: BTreeMap<&str, u64> = BTreeMap::new();
    let mut maximum_depth = 0u64;
    while let Some(id) = ready.iter().next().copied() {
        ready.remove(id);
        let depth = graph.nodes[id]
            .op
            .dependencies()
            .iter()
            .filter_map(|dependency| depths.get(dependency).copied())
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        depths.insert(id, depth);
        maximum_depth = maximum_depth.max(depth);
        order.push(id.to_owned());
        if let Some(children) = dependents.get(id) {
            for child in children {
                if let Some(degree) = indegree.get_mut(child) {
                    *degree -= 1;
                    if *degree == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }
    if order.len() == graph.nodes.len() {
        Ok((order, maximum_depth))
    } else {
        let cyclic = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree != 0).then_some(*id))
            .min()
            .unwrap_or("")
            .to_owned();
        Err(cyclic)
    }
}

fn type_error(node: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(DiagnosticCode::TypeMismatch, message).at(node.to_owned())
}

fn require_type(
    node: &str,
    actual: &Type,
    expected: &Type,
    operand: &str,
) -> Result<(), Diagnostic> {
    if actual == expected {
        Ok(())
    } else {
        Err(type_error(
            node,
            format!(
                "{operand} must be {}, got {}",
                type_name(expected),
                type_name(actual)
            ),
        ))
    }
}

fn check_types(graph: &Graph, order: &[NodeId]) -> Result<BTreeMap<NodeId, Type>, Diagnostic> {
    let mut types = BTreeMap::new();
    for id in order {
        let node = &graph.nodes[id];
        let ty = |dependency: &str| types.get(dependency).expect("topological dependency type");
        let output = match &node.op {
            Op::Input { input } => graph.inputs[input].ty.clone(),
            Op::Const { value } => value.ty(),
            Op::Not { input } => {
                require_type(id, ty(input), &Type::Bool, "not operand")?;
                Type::Bool
            }
            Op::And { inputs } | Op::Or { inputs } => {
                for dependency in inputs {
                    require_type(id, ty(dependency), &Type::Bool, "boolean operand")?;
                }
                Type::Bool
            }
            Op::Eq { left, right } | Op::Ne { left, right } => {
                if ty(left) != ty(right) {
                    return Err(type_error(id, "equality operands must have the same type"));
                }
                Type::Bool
            }
            Op::Lt { left, right }
            | Op::Le { left, right }
            | Op::Gt { left, right }
            | Op::Ge { left, right } => {
                if ty(left) != ty(right) || !matches!(ty(left), Type::Int | Type::Text) {
                    return Err(type_error(
                        id,
                        "ordered comparison operands must both be int or both be text",
                    ));
                }
                Type::Bool
            }
            Op::If { cond, then, r#else } => {
                require_type(id, ty(cond), &Type::Bool, "if condition")?;
                if ty(then) != ty(r#else) {
                    return Err(type_error(id, "if branches must have the same type"));
                }
                ty(then).clone()
            }
            Op::First { input } => match ty(input) {
                Type::List(element) => (**element).clone(),
                actual => {
                    return Err(type_error(
                        id,
                        format!("first requires a list, got {}", type_name(actual)),
                    ));
                }
            },
            Op::Index { input, .. } => match ty(input) {
                Type::List(element) => (**element).clone(),
                actual => {
                    return Err(type_error(
                        id,
                        format!("index requires a list, got {}", type_name(actual)),
                    ));
                }
            },
            Op::Len { input } => match ty(input) {
                Type::Text | Type::List(_) => Type::Int,
                actual => {
                    return Err(type_error(
                        id,
                        format!("len requires text or a list, got {}", type_name(actual)),
                    ));
                }
            },
            Op::Get { input, key } => match ty(input) {
                Type::Record(fields) => match fields.get(key) {
                    Some(field) => field.clone(),
                    None => {
                        return Err(Diagnostic::new(
                            DiagnosticCode::MissingKey,
                            format!("record type has no statically declared key '{key}'"),
                        )
                        .at(id.clone()));
                    }
                },
                actual => {
                    return Err(type_error(
                        id,
                        format!("get requires a record, got {}", type_name(actual)),
                    ));
                }
            },
            Op::Env { .. } | Op::Time | Op::Random | Op::Host => {
                unreachable!("nondeterministic sources are rejected before type checking")
            }
        };
        types.insert(id.clone(), output);
    }
    Ok(types)
}

fn evaluation_diag(
    code: DiagnosticCode,
    node: &str,
    message: impl Into<String>,
) -> EvaluationError {
    EvaluationError::new(Diagnostic::new(code, message).at(node.to_owned()))
}

fn charge_memory(
    used: &mut u64,
    charge: u64,
    budget: Budget,
    node: &str,
) -> Result<(), EvaluationError> {
    *used = used.saturating_add(charge);
    if *used > budget.max_memory_bytes {
        return Err(EvaluationError::new(
            Diagnostic::new(
                DiagnosticCode::MemoryBudgetExceeded,
                "logical memory budget exceeded during deterministic evaluation",
            )
            .bounds(budget.max_memory_bytes, *used)
            .at(node.to_owned()),
        ));
    }
    Ok(())
}

fn value_eq(left: &Value, right: &Value) -> bool {
    left == right
}

fn value_cmp(left: &Value, right: &Value) -> std::cmp::Ordering {
    match (left, right) {
        (Value::Int(left), Value::Int(right)) => left.cmp(right),
        (Value::Text(left), Value::Text(right)) => left.as_bytes().cmp(right.as_bytes()),
        _ => std::cmp::Ordering::Equal,
    }
}

fn eval_node(
    id: &str,
    op: &Op,
    inputs: &BTreeMap<String, Value>,
    cache: &BTreeMap<NodeId, Value>,
) -> Result<Value, EvaluationError> {
    let get = |dependency: &str| cache.get(dependency).expect("topological dependency value");
    match op {
        Op::Input { input } => Ok(inputs[input].clone()),
        Op::Const { value } => Ok(value.clone()),
        Op::Not { input } => match get(input) {
            Value::Bool(value) => Ok(Value::Bool(!value)),
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "not operand is not bool",
            )),
        },
        Op::And { inputs } => {
            let mut result = true;
            for dependency in inputs {
                match get(dependency) {
                    Value::Bool(value) => result &= *value,
                    _ => {
                        return Err(evaluation_diag(
                            DiagnosticCode::TypeMismatch,
                            id,
                            "and operand is not bool",
                        ));
                    }
                }
            }
            Ok(Value::Bool(result))
        }
        Op::Or { inputs } => {
            let mut result = false;
            for dependency in inputs {
                match get(dependency) {
                    Value::Bool(value) => result |= *value,
                    _ => {
                        return Err(evaluation_diag(
                            DiagnosticCode::TypeMismatch,
                            id,
                            "or operand is not bool",
                        ));
                    }
                }
            }
            Ok(Value::Bool(result))
        }
        Op::Eq { left, right } => Ok(Value::Bool(value_eq(get(left), get(right)))),
        Op::Ne { left, right } => Ok(Value::Bool(!value_eq(get(left), get(right)))),
        Op::Lt { left, right } => Ok(Value::Bool(value_cmp(get(left), get(right)).is_lt())),
        Op::Le { left, right } => Ok(Value::Bool(value_cmp(get(left), get(right)).is_le())),
        Op::Gt { left, right } => Ok(Value::Bool(value_cmp(get(left), get(right)).is_gt())),
        Op::Ge { left, right } => Ok(Value::Bool(value_cmp(get(left), get(right)).is_ge())),
        Op::If { cond, then, r#else } => match get(cond) {
            Value::Bool(true) => Ok(get(then).clone()),
            Value::Bool(false) => Ok(get(r#else).clone()),
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "if condition is not bool",
            )),
        },
        Op::First { input } => match get(input) {
            Value::List(values) => values.first().cloned().ok_or_else(|| {
                evaluation_diag(
                    DiagnosticCode::EmptyInput,
                    id,
                    "first cannot project an empty list",
                )
            }),
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "first input is not a list",
            )),
        },
        Op::Index { input, index } => match get(input) {
            Value::List(values) => {
                if *index >= values.len() as u64 {
                    return Err(EvaluationError::new(
                        Diagnostic::new(
                            DiagnosticCode::IndexOutOfBounds,
                            "fixed list index is outside the input snapshot list",
                        )
                        .bounds(values.len() as u64, *index)
                        .at(id.to_owned()),
                    ));
                }
                let index = usize::try_from(*index).expect("index is bounded by list length");
                Ok(values[index].clone())
            }
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "index input is not a list",
            )),
        },
        Op::Len { input } => match get(input) {
            Value::Text(text) => Ok(Value::Int(text.len() as i64)),
            Value::List(values) => Ok(Value::Int(values.len() as i64)),
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "len input is neither text nor a list",
            )),
        },
        Op::Get { input, key } => match get(input) {
            Value::Record(fields) => fields.get(key).cloned().ok_or_else(|| {
                evaluation_diag(
                    DiagnosticCode::MissingKey,
                    id,
                    format!("input snapshot record has no key '{key}'"),
                )
            }),
            _ => Err(evaluation_diag(
                DiagnosticCode::TypeMismatch,
                id,
                "get input is not a record",
            )),
        },
        Op::Env { .. } | Op::Time | Op::Random | Op::Host => Err(evaluation_diag(
            DiagnosticCode::NondeterministicInput,
            id,
            "nondeterministic source nodes are never evaluable",
        )),
    }
}

fn evaluate_verified(
    admitted: &AdmittedGraph,
    snapshot: &Snapshot,
) -> Result<Decision, EvaluationError> {
    let graph = &admitted.graph;
    for (name, spec) in &graph.inputs {
        let value = snapshot.values.get(name).ok_or_else(|| {
            EvaluationError::new(Diagnostic::new(
                DiagnosticCode::MissingInput,
                format!("required deterministic input '{name}' is absent"),
            ))
        })?;
        if !value_matches_type(value, &spec.ty) {
            return Err(EvaluationError::new(
                Diagnostic::new(
                    DiagnosticCode::TypeMismatch,
                    format!(
                        "input '{name}' does not match its declared {} shape",
                        type_name(&spec.ty)
                    ),
                )
                .at(name.clone()),
            ));
        }
        if value.logical_memory() > spec.max_bytes {
            return Err(EvaluationError::new(
                Diagnostic::new(
                    DiagnosticCode::InputTooLarge,
                    format!("input '{name}' exceeds its declared logical memory bound"),
                )
                .bounds(spec.max_bytes, value.logical_memory())
                .at(name.clone()),
            ));
        }
    }
    if let Some(extra) = snapshot
        .values
        .keys()
        .find(|name| !graph.inputs.contains_key(*name))
    {
        return Err(EvaluationError::new(
            Diagnostic::new(
                DiagnosticCode::ExtraneousInput,
                format!("input snapshot contains undeclared input '{extra}'"),
            )
            .at(extra.clone()),
        ));
    }

    let input_memory = saturating_add_many(
        snapshot
            .values
            .values()
            .map(|value| 16u64.saturating_add(value.logical_memory())),
    );
    let mut memory = admitted.plan.structural_memory;
    let mut peak_memory = memory;
    charge_memory(
        &mut memory,
        input_memory,
        admitted.budget,
        "<input-snapshot>",
    )?;
    peak_memory = peak_memory.max(memory);

    let mut cache: BTreeMap<NodeId, Value> = BTreeMap::new();
    let mut steps = 0u64;
    for id in &admitted.plan.order {
        let node = &graph.nodes[id];
        steps = steps.saturating_add(node.op.step_cost());
        if steps > admitted.budget.max_steps {
            return Err(EvaluationError::new(
                Diagnostic::new(
                    DiagnosticCode::StepBudgetExceeded,
                    "instruction-step budget exceeded during deterministic evaluation",
                )
                .bounds(admitted.budget.max_steps, steps)
                .at(id.clone()),
            ));
        }
        let value = eval_node(id, &node.op, &snapshot.values, &cache)?;
        let charge = 16u64.saturating_add(value.logical_memory());
        charge_memory(&mut memory, charge, admitted.budget, id)?;
        peak_memory = peak_memory.max(memory);
        cache.insert(id.clone(), value);
    }

    let mut outputs = BTreeMap::new();
    for (name, target) in &graph.outputs {
        steps = steps.saturating_add(1);
        if steps > admitted.budget.max_steps {
            return Err(EvaluationError::new(
                Diagnostic::new(
                    DiagnosticCode::StepBudgetExceeded,
                    "instruction-step budget exceeded during output materialization",
                )
                .bounds(admitted.budget.max_steps, steps)
                .at(target.clone()),
            ));
        }
        let value = cache.get(target).expect("verified output node").clone();
        let charge = 16u64.saturating_add(value.logical_memory());
        charge_memory(&mut memory, charge, admitted.budget, target)?;
        peak_memory = peak_memory.max(memory);
        outputs.insert(name.clone(), value);
    }

    let digest = decision_digest(admitted.fingerprint(), &outputs);
    Ok(Decision {
        outputs,
        steps,
        peak_memory_bytes: peak_memory,
        digest,
    })
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(value.to_string().as_bytes());
    out.push(b':');
}

fn encode_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.extend_from_slice(b"null;"),
        Value::Bool(false) => out.extend_from_slice(b"false;"),
        Value::Bool(true) => out.extend_from_slice(b"true;"),
        Value::Int(value) => {
            out.extend_from_slice(b"int");
            encode_u64(out, value.unsigned_abs());
            out.extend_from_slice(if *value < 0 { b"-" } else { b"+" });
        }
        Value::Text(text) => {
            out.extend_from_slice(b"text");
            encode_u64(out, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
            out.push(b';');
        }
        Value::List(values) => {
            out.extend_from_slice(b"list");
            encode_u64(out, values.len() as u64);
            for value in values {
                encode_value(out, value);
            }
        }
        Value::Record(fields) => {
            out.extend_from_slice(b"record");
            encode_u64(out, fields.len() as u64);
            for (key, value) in fields {
                encode_u64(out, key.len() as u64);
                out.extend_from_slice(key.as_bytes());
                encode_value(out, value);
            }
        }
    }
}

fn decision_digest(fingerprint: &str, outputs: &BTreeMap<String, Value>) -> String {
    let mut bytes = b"policy-graph-decision-v1\n".to_vec();
    bytes.extend_from_slice(fingerprint.as_bytes());
    bytes.push(b'\n');
    encode_u64(&mut bytes, outputs.len() as u64);
    for (name, value) in outputs {
        encode_u64(&mut bytes, name.len() as u64);
        bytes.extend_from_slice(name.as_bytes());
        encode_value(&mut bytes, value);
    }
    sha256_hex(&bytes)
}
