# Orditela execution domain

These terms distinguish work, the authority to perform it, and evidence that it happened.

## Participants and work

**Embedder**: A product that uses Orditela to provide execution to its users or services.

**Execution host**: The trusted owner that admits runs, supplies their resources and keeps their authoritative records. A product can embed a host or act as its client.

**Agent definition**: A description of an agent and the capabilities it advertises. Neither a definition nor a profile is an execution identity.

**Participant**: An agent instance acting for a principal in a particular workspace, with a bounded role in a run. Two participants using the same agent definition need not have the same authority.

**Run**: One admitted unit of work with a durable identity and an accountable host. A product task may span multiple runs; a run is not a conversation, process, or model turn.

**Attempt**: One ownership period for executing part or all of a run. Reattaching an observer does not create an attempt.

**Observer**: A reader entitled to some projection of a run. Observation neither owns execution nor confers the right to cancel.

**Driver**: The binding between the host and an agent's native interaction protocol. A native session is a driver resource, not the identity of a run.

**Executor**: The owner that can perform a particular operation and supply first-hand evidence about its outcome. A driver can also be an executor, but translating a message does not make it the executor of a downstream effect.

**Isolation domain**: Participants whose execution may share resources without exposing state or authority across their trust boundaries. A common workspace, binary or provider alone does not make two participants compatible.

**Failure domain**: The set of work affected by the loss of one owner or resource. It describes what stops making progress, not who may access it.

## Authority and evidence

**Capability**: An operation an implementation supports under stated conditions. Support is not authorization.

**Grant**: Revocable authority for a principal to perform specified operations on specified resources within a scope.

**Permit**: Authority to admit one identified effect under a current grant. It is neither a reusable grant nor a receipt.

**Effect**: An identified operation with an observable external consequence, including a paid or otherwise non-repeatable request.

**Receipt**: Evidence from the responsible executor about an identified effect. Acceptance of a request, transport delivery and a model's own report are not receipts for the effect.

**In doubt**: The effect may have occurred, but its outcome cannot yet be established. This is not evidence of failure and not permission to repeat it.

**Artifact**: An identified, versioned output with provenance and an access scope. Knowledge of an artifact reference is not a read or write grant.

## Runtime, isolation and effects

**Capability handle (`CapId`)**: An unforgeable, broker-issued reference to a specific resource and operation mask. Handles replace ambient filesystem paths and environment credentials.

**Attenuation**: Deriving a strictly narrower capability handle (`derive(cap, mask)`) for a delegated participant. Derived handles cannot exceed the parent's rights and are invalidated atomically when the parent's broker capability slot increments its revocation generation.

**Sterile standby / Zygote specialization**: A zero-state, zero-secret pre-warmed worker template that undergoes an irreversible one-way specialization into a single isolation domain (entering OS confinement and receiving its broker IPC handle) and is destroyed on exit without ever returning to the standby pool.

**Algebraic effect**: A typed request for an external or privileged operation (`CallModel`, `CallTool`, `WriteArtifact`, `RequestApproval`, `SpawnFrame`) raised by a participant and intercepted by an outer host handler stack.

**Effect handler**: A composable host-side interceptor that observes, gates, bills, yields, fulfills, or deterministically replays an algebraic effect without altering kernel invariants.

**Yield (Execution suspension)**: A durable suspension checkpoint that persists a bounded continuation token and explicit wake condition in the WAL, releasing worker processes and concurrency slots while preserving the original `EffectId`.

**Wake condition**: The named event required to resume a yielded run—human approval, quota replenishment, target artifact revision, or wall-clock deadline—paired with an authority-epoch check before execution continues.

**Supervision tree**: An Erlang/OTP-style lifecycle ownership hierarchy (`one_for_one`, `rest_for_one`, `temporary`) governing fault restarts and draining, kept strictly distinct from readiness dependencies and read-only observers.

**Fencing token**: A monotonically increasing `(domain_epoch, owner_epoch, attempt)` tuple checked at every broker and storage commit boundary to reject stale owners and late writes.

**MVCC workspace snapshot**: An immutable, copy-on-write workspace view (`APFS clonefile`, Linux `overlayfs`, or isolated worktree) assigned per frame so concurrent readers and writers never mutate a shared directory directly; publication commits via broker-enforced `CAS(expected_rev, new_rev)`.

**Agent DevTools Protocol (ADP)**: The standard local inspection, causal trace, interactive steer/breakpoint, and deterministic replay protocol exposed by the runtime shell to developer tooling and derivative embedders.

**App Shell & CapManifest**: The Electron-analogous embedder wrapper (`orditela-shell`) and its declarative preload capability manifest declaring which host handlers, broker scopes, and UI/service bridges an application exposes.

**Dynamic memory cap**: A runtime-effective soft or hard process-tree memory limit recomputed by the kernel memory balancer from host memory pressure, swap charge, operating-system reserve, workload priority weights and declared caps. It is a governance control, not a business failure or a static rlimit.

**Adaptive subordinate-process balancing**: The shell control-plane loop that measures every managed subordinate process tree through platform-owned scalar sidebands, reallocates weighted fair-share memory budgets, and applies throttle, yield-for-memory or complete-tree eviction without consuming high-throughput workload output streams.

**Memory-pressure action**: A deterministic resource-governance transition (`Throttle`, `YieldForMemory`, `Resume`, or `EvictTree`) selected by the memory balancer and applied by the operating-system enforcement adapter. It is distinct from workload business failure.

**Resource-budget-exceeded receipt**: A structured scalar receipt proving that a managed process tree exceeded its effective memory budget or the host entered critical pressure. The receipt carries numeric usage, caps, reason and process count only; it contains no private paths, credentials or ambient environment.
