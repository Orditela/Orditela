# Deterministic policy graphs

Orditela's policy kernel can replace dynamic policy scripts with an immutable
policy graph. The implementation is split into `orditela-policy-ir` (canonical
data types and JSON IR) and `orditela-policy-eval` (eBPF-style admission plus
the fast evaluation path). Both crates are Apache-2.0 workspace components and
use `#![forbid(unsafe_code)]`.

A graph never receives process authority. Its only inputs are the immutable
snapshot supplied by the trusted host for one evaluation. The implementation
has no filesystem, network, clock, random-number or `std::env` access. Nodes
named `env`, `time`, `random` and `host` exist only so the loader can reject
them explicitly; they have no evaluation behavior.

## Admission contract

`Verifier::load_json` (or `GraphPolicy::load_json` in `orditela-evolution`)
performs admission before a graph becomes evaluable:

1. parse canonical JSON IR version 1;
2. validate declared inputs, node references, outputs and operation types;
3. reject ambient or nondeterministic source nodes;
4. topologically sort the data-flow graph and reject recursive cycles;
5. enforce the maximum dependency depth;
6. compute a conservative worst-case instruction-step count;
7. compute a conservative platform-neutral logical-memory bound.

Refusal returns structured, serializable `Diagnostic` values. Stable codes are:

| Code | Meaning |
|---|---|
| `invalid_ir` | malformed JSON or graph shape |
| `unsupported_version` | IR version is not 1 |
| `invalid_budget` | a zero step, memory or depth budget |
| `invalid_input_spec` | blank input name or zero input byte bound |
| `unknown_node` | edge or output references a missing node |
| `unknown_input` | input node references an undeclared snapshot input |
| `missing_key` | record projection is not statically present |
| `type_mismatch` | operand or snapshot input has the wrong type/shape |
| `nondeterministic_input` | environment, host, clock or randomness probe |
| `recursion_bound_exceeded` | cyclic data flow would require recursive re-evaluation |
| `depth_budget_exceeded` | dependency chain exceeds the static depth budget |
| `step_budget_exceeded` | worst-case instruction steps exceed the budget |
| `memory_budget_exceeded` | worst-case logical memory exceeds the budget |
| `missing_input` / `extraneous_input` | snapshot does not exactly match declarations |
| `input_too_large` | snapshot value exceeds its declared logical-memory bound |
| `empty_input` / `index_out_of_bounds` | deterministic list projection failure |

`Budget::build_class()` defaults to 4,096 instruction steps, 1 MiB of logical
memory and depth 512. A host may choose a tighter budget. Memory is a fixed
logical accounting unit, not RSS or allocator layout, so the same graph and
snapshot report the same values on every supported platform.

## Minimal routing graph

This graph selects `reviewer` for the `heavy` condition and otherwise selects
the first host-supplied eligible channel. Eligibility remains host authority:
the kernel refuses a graph decision outside the supplied eligible list.

```json
{
  "version": 1,
  "inputs": {
    "condition": { "type": "text", "max_bytes": 256 },
    "eligible": { "type": { "list": "text" }, "max_bytes": 2048 }
  },
  "nodes": {
    "condition": { "op": "input", "input": "condition" },
    "eligible": { "op": "input", "input": "eligible" },
    "heavy-label": { "op": "const", "value": { "type": "text", "value": "heavy" } },
    "pinned": { "op": "const", "value": { "type": "text", "value": "reviewer" } },
    "is-heavy": { "op": "eq", "left": "condition", "right": "heavy-label" },
    "fallback": { "op": "first", "input": "eligible" },
    "decision": { "op": "if", "cond": "is-heavy", "then": "pinned", "else": "fallback" }
  },
  "outputs": { "channel": "decision" }
}
```

The worst-case static cost of this graph is 14 instruction steps. In Rust:

```rust
use orditela_evolution::GraphPolicy;
use orditela_policy_eval::Budget;

let policy = GraphPolicy::load_json(source, Budget::build_class())?;
let eligible = vec!["writer".to_owned(), "reviewer".to_owned()];
let (channel, decision) = policy.select_with_decision("heavy", &eligible)?;
assert_eq!(channel, "reviewer");
assert_eq!(decision.steps(), 14);
```

## Determinism and decision digests

Evaluation uses the topological plan computed at admission. Each node runs at
most once; output materialization is included in the step count. Snapshots are
stored in sorted-key order, composite IR maps are `BTreeMap`s, and the value
language has no floats, platform-width integers, timestamps or random ordering.
The decision digest is lowercase SHA-256 over the canonical graph fingerprint
and a canonical binary encoding of the output map.

For the graph above and snapshot
`condition = "heavy", eligible = ["writer", "reviewer"]`, the cross-platform
conformance digest is:

```text
d747c5191bd6081ed4b0cf2c9b87569d12cf7e64219fbe1daee4266edb2b6862
```

The complete stable summary is:

```json
{"digest":"d747c5191bd6081ed4b0cf2c9b87569d12cf7e64219fbe1daee4266edb2b6862","outputs":{"channel":{"type":"text","value":"reviewer"}},"peak_memory_bytes":1816,"steps":14}
```

Changing the graph or a decision output changes the digest. Reordering snapshot
insertion does not; the digest commits to the deterministic decision itself,
not to incidental input construction order.
