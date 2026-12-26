# Capability index

Start with the [README](../README.md). Run `orditela integrity list` to see the local capabilities. For `hash`, `check`, `write`, `verify` and `lookup`, see the [framework guide](framework.md). It also shows how a separate Rust caller in this package reuses `orditela_local::integrity` and how to compose capabilities with `orditela_sdk::capability`.

**Composable** marks a capability wired into the local integrity composition. **Work** marks an `orditela work` path. **Indirect** means a dependency uses only part of the component. The entry column describes each component's own interface, not additional Orditela commands.

These labels describe connections, not live model runs. Keep permissions and receipts with the host. If an outcome is unknown, look up the original action rather than repeating it.

## Agent sessions and context

| Capability | Entry and prerequisites | Connection |
|---|---|---|
| A4AA · native sessions | Use `a4aa::Adapter` with a provider card and `SessionRequest`. The selected CLI must be installed and authorized. | **Work** · native turns on macOS/Linux use the Codex or Claude card. No other card is implied. |
| ACOP · history types | Core session history structures consumed by the adapter layer. | **Indirect** · A4AA uses core types, not a complete history transfer. |
| AHE · event hooks | Hook installation definitions consumed by the adapter layer for supported harnesses. | **Indirect** · A4AA uses installation support, not proof of enforcement. |
| token-usage-detector · usage signals | Token and usage signal extraction within native adapter responses. | **Indirect** · A4AA uses the detector, not an external accounting pipeline. |

## Coordination and integrity

| Capability | Entry and prerequisites | Connection |
|---|---|---|
| Coordination · claims and receipts | Embedded rusqlite SQLite WAL store in the private job state directory. Retain the original store, command ID and attempt identity for lookup. | **Composable** · claim the original command and record its receipt. **Work** · coordinated claims and settlement. A claim alone does not prove completion. |
| Resource conflicts · local dispatch policy | In-process comparison of requested resources with active local work and file lock contention. Stop on refusal. | **Composable** · local resource check. **Work** · coordinated dispatch and separate file publication checks. A pass is not a claim. |
| Deterministic policy graph admission | `orditela_evolution::GraphPolicy` with `orditela-policy-ir`/`orditela-policy-eval`; supply canonical JSON IR and an explicit budget. | **Composable** · deterministic static verifier and bounded evaluator for trusted-host policy decisions. Admission is not permission to execute a channel. |
