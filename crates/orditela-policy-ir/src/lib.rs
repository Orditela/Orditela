//! Deterministic data-flow IR for Orditela policy graphs.
//!
//! The IR is intentionally small: immutable input bindings, constants,
//! comparisons, boolean composition and deterministic projections. It has no
//! clock, randomness, filesystem, network or ambient-environment primitive.
//! Nondeterministic source nodes are representable solely so an admission
//! verifier can reject them with a precise diagnostic instead of executing
//! them accidentally.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The only IR version implemented by this crate.
pub const IR_VERSION: u32 = 1;

/// A node identifier in a policy graph.
pub type NodeId = String;

/// The statically known type of an input, intermediate node or output.
///
/// Serde's externally tagged representation is deliberately compact in JSON:
/// primitive types are strings (`"bool"`), a list is `{"list":"text"}` and a
/// record is `{"record":{"field":"int"}}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Type {
    Null,
    Bool,
    Int,
    Text,
    /// An opaque value. It may be passed through to an output, but the
    /// verifier does not permit it to feed an operation whose result type or
    /// ordering depends on the value's concrete type.
    Any,
    List(Box<Type>),
    Record(BTreeMap<String, Type>),
}

/// A deterministic scalar or immutable composite value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<Value>),
    Record(BTreeMap<String, Value>),
}

impl Value {
    pub fn text(value: impl Into<String>) -> Self {
        Self::Text(value.into())
    }

    pub fn text_list(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::List(values.into_iter().map(Into::into).map(Self::Text).collect())
    }

    /// The concrete type of this value. An empty list uses `Null` as a
    /// placeholder element type because the IR has no separate bottom type.
    pub fn ty(&self) -> Type {
        match self {
            Value::Null => Type::Null,
            Value::Bool(_) => Type::Bool,
            Value::Int(_) => Type::Int,
            Value::Text(_) => Type::Text,
            Value::List(values) => {
                let mut element = None;
                for value in values {
                    let ty = value.ty();
                    match element {
                        None => element = Some(ty),
                        Some(ref current) if *current == ty => {}
                        Some(_) => {
                            element = Some(Type::Any);
                            break;
                        }
                    }
                }
                Type::List(Box::new(element.unwrap_or(Type::Null)))
            }
            Value::Record(fields) => Type::Record(
                fields
                    .iter()
                    .map(|(key, value)| (key.clone(), value.ty()))
                    .collect(),
            ),
        }
    }

    /// A platform-independent logical memory size in bytes.
    ///
    /// This is a deterministic accounting unit, not an allocator measurement.
    /// It intentionally excludes `usize`, pointer width and allocator layout.
    pub fn logical_memory(&self) -> u64 {
        match self {
            Value::Null | Value::Bool(_) => 8,
            Value::Int(_) => 16,
            Value::Text(text) => 16u64.saturating_add(text.len() as u64),
            Value::List(values) => values.iter().fold(16u64, |total, value| {
                total
                    .saturating_add(8)
                    .saturating_add(value.logical_memory())
            }),
            Value::Record(fields) => fields.iter().fold(16u64, |total, (key, value)| {
                total
                    .saturating_add(16)
                    .saturating_add(key.len() as u64)
                    .saturating_add(value.logical_memory())
            }),
        }
    }
}

/// A declared external input. Inputs are supplied by the caller as one frozen
/// snapshot; the graph never reads them from the process environment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    #[serde(rename = "type")]
    pub ty: Type,
    /// Maximum logical memory accepted for this input.
    pub max_bytes: u64,
}

impl InputSpec {
    pub fn new(ty: Type, max_bytes: u64) -> Self {
        Self { ty, max_bytes }
    }
}

/// One deterministic data-flow operation, plus explicitly marked
/// nondeterministic source operations for admission-time rejection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// Read one immutable value from the caller-supplied input snapshot.
    Input {
        input: String,
    },
    /// An immutable constant embedded in the graph.
    Const {
        value: Value,
    },
    Not {
        input: NodeId,
    },
    And {
        inputs: Vec<NodeId>,
    },
    Or {
        inputs: Vec<NodeId>,
    },
    Eq {
        left: NodeId,
        right: NodeId,
    },
    Ne {
        left: NodeId,
        right: NodeId,
    },
    Lt {
        left: NodeId,
        right: NodeId,
    },
    Le {
        left: NodeId,
        right: NodeId,
    },
    Gt {
        left: NodeId,
        right: NodeId,
    },
    Ge {
        left: NodeId,
        right: NodeId,
    },
    If {
        cond: NodeId,
        then: NodeId,
        #[serde(rename = "else")]
        r#else: NodeId,
    },
    /// First element of a list. An empty list is an evaluation-time domain
    /// error, never a host lookup or implicit fallback.
    First {
        input: NodeId,
    },
    /// Fixed-index list projection.
    Index {
        input: NodeId,
        index: u64,
    },
    /// Byte length for text, element count for lists.
    Len {
        input: NodeId,
    },
    /// Named record projection.
    Get {
        input: NodeId,
        key: String,
    },

    /// Ambient environment probe. Never evaluable; admission must reject it.
    Env {
        name: Option<String>,
    },
    /// Wall-clock or monotonic clock probe. Never evaluable.
    Time,
    /// Random or pseudo-random host entropy probe. Never evaluable.
    Random,
    /// Host/platform identity probe. Never evaluable.
    Host,
}

impl Op {
    /// Data dependencies of this node in deterministic left-to-right order.
    pub fn dependencies(&self) -> Vec<&str> {
        match self {
            Op::Input { .. }
            | Op::Const { .. }
            | Op::Env { .. }
            | Op::Time
            | Op::Random
            | Op::Host => Vec::new(),
            Op::Not { input } | Op::First { input } | Op::Len { input } => vec![input],
            Op::Index { input, .. } | Op::Get { input, .. } => vec![input],
            Op::And { inputs } | Op::Or { inputs } => inputs.iter().map(String::as_str).collect(),
            Op::Eq { left, right }
            | Op::Ne { left, right }
            | Op::Lt { left, right }
            | Op::Le { left, right }
            | Op::Gt { left, right }
            | Op::Ge { left, right } => vec![left, right],
            Op::If { cond, then, r#else } => vec![cond, then, r#else],
        }
    }

    /// Whether this node observes anything outside the frozen input snapshot.
    pub fn is_nondeterministic_source(&self) -> bool {
        matches!(self, Op::Env { .. } | Op::Time | Op::Random | Op::Host)
    }

    /// Deterministic worst-case instruction-step cost. Fan-in counts because
    /// every dependency edge must be resolved exactly once.
    pub fn step_cost(&self) -> u64 {
        1u64.saturating_add(self.dependencies().len() as u64)
    }

    /// Memory embedded by a constant node. Other nodes are zero here; their
    /// upper bounds are derived from input and constant bounds by the verifier.
    pub fn embedded_memory(&self) -> u64 {
        match self {
            Op::Const { value } => value.logical_memory(),
            _ => 0,
        }
    }
}

/// One node in the immutable data-flow graph.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Node {
    #[serde(flatten)]
    pub op: Op,
}

impl Node {
    pub fn new(op: Op) -> Self {
        Self { op }
    }
}

/// Canonical policy graph IR.
///
/// All maps are `BTreeMap`s. Together with the absence of floating-point
/// values, platform integers, timestamps and random ordering, this makes the
/// canonical JSON bytes reproducible across platforms.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    pub version: u32,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputSpec>,
    #[serde(default)]
    pub nodes: BTreeMap<NodeId, Node>,
    #[serde(default)]
    pub outputs: BTreeMap<String, NodeId>,
}

impl Graph {
    /// Parse one graph from its JSON IR representation.
    pub fn from_json(source: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(source)
    }

    /// Emit stable JSON bytes for this in-memory graph. Map keys and struct
    /// field order are deterministic; no platform-dependent value is present.
    pub fn to_canonical_json(&self) -> String {
        serde_json::to_string(self).expect("graph IR values are always serializable")
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.to_canonical_json().into_bytes()
    }
}
