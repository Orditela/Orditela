# Orditela

Start with the [capability index](docs/capabilities.md) and the
[local framework guide](docs/framework.md). `orditela integrity list` shows
registered capabilities. The source integrity workflow uses the in-process
coordination runtime and the existing Runtime without starting an Agent.

Orditela is an embeddable Agent OS kernel prototype. The first runnable slice
is a reviewed document: two participants use the same host, but only one can
publish. The host records what it **knows**, even when a write's reply is lost.

## Work control without a model

On macOS or Linux, `orditela work STATE_DIR ACTION` takes one JSON object
on stdin (`status` takes none). Use a new private state directory outside
the workspace and exact, shareable relative file paths. These commands
make a real assignment, read the authorized file, and revoke the assignment
before dispatch. They do not start an Agent or modify the original.

```sh
cargo build --offline --locked -j 1 -p orditela-local --bin orditela
bin=./target/debug/orditela
root=$(mktemp -d)
mkdir "$root/repo"
printf abc > "$root/repo/note.md"
work() { "$bin" work "$root/state" "$1"; }
printf '{"workId":"notes","workspace":"%s/repo","goal":"Review notes","requirements":[],"scope":["note.md"]}' "$root" | work init
printf '%s' '{"epoch":1,"id":"read","stepId":"read","agent":"codex","model":"default","step":"Read note","scope":["note.md"]}' | work assign
printf '%s' '{"id":"read","path":"note.md"}' | work context
printf '%s' '{"epoch":1,"requirements":["Preserve the title"]}' | work revise
work status
```

Offline builds require the locked dependencies in the Cargo cache. Expect
`epoch: 2`, `generation: 1`, and the original action `stopped`. Repeating
the old `context` request must now fail with `stale_action`.

Choose manual `assign` or a coordinated `plan` with ordered `steps`.
`plan` and `apply` reject unfinished manual assignments. Finish them or
use `reassign` with the current `epoch` to revoke outstanding assignments,
then use the new epoch. `revise`, `reassign`, and `retarget` archive the
old plan; only `retarget` changes the goal generation. `stop` and `resume`
preserve the plan for `replan`. Revocation is not proof of cancellation:
use `lookup` with the original `id` to reconcile missing results. Do not
repeat an uncertain operation. Missing evidence can leave work blocked.

Revocation does not erase a successful read-only turn. Its receipt stays
with the original action, but a late acknowledgement or uncommitted proposal
cannot authorize further work. A dependency orders steps; it does not grant
access to another step's files. When several steps edit one authorized path,
the current file must match the last verified publication in an unbroken
chain of base digests. The work CLI waits for the existing writer lock
instead of discarding a returned result on contention.

Local `stopped` and external cleanup are independent. Inspect the action's
`reconciliationPending` field. `admission` means a pending command may
still appear, but no claim could have been requested. New work can proceed.
`claim` means a lease may still arrive; `settlement` means a known lease
needs its terminal receipt. These two states block new dispatch. Use
`lookup` with that original action ID even if the local action is stopped.
An empty lookup is not a final negative result. Reconciliation checks the
original private database and command identity; it never claims or dispatches.

`cleanup` means the adapter has not confirmed session shutdown. A known
result is still recorded and queryable, but cannot authorize new effects.
The original process retains the session and can retry closing it when
`lookup` notifies it. If the owner has gone away without proof, the block
remains: a missing socket is not proof of cleanup. `stopCause` distinguishes
operator control from a lost, expired or unconfirmed renewal. A late result
cannot restore revoked authority or permit publication under an expired lease.

### Reviewing a delayed proposal

`context` reads the current workspace. Once a coordinated action has
started, this requires a live, matching command and attempt in the original
private coordination store. A finished or settled action grants no new read.
`status` and `lookup` report stored facts instead. A trusted local operator
can read the original pending proposal without reading the workspace:
use `lookup` with `id`, current `epoch`, `phase: "start"` and
`includeProposal: true`. This is limited to the current assignment and
scope, and does not approve the proposal.

For coordinated work, pass `id`, `epoch`, `path`, `sha256` and
`authorizePublication: true` to `review`, then explicitly confirm the
same fields with `commit`. The digest is the proposed content's SHA-256.
`review` opens the approval checkpoint; it does not write the file.
`commit` requests a separate file-only permission through the coordinated
lease store.
Natural expiry of an otherwise intact turn lease need not repeat the Agent
turn. This does not extend that lease. Cancellation, changed terms or base,
an unconfirmed result, or missing proof cannot be overridden by consent.
To withdraw just an unissued proposal, use `stop` with `id`, `epoch`,
`path` and `sha256`. Without an ID, `stop` still stops the entire work.

The read-only check is pinned to the 0.3.0 coordination grant format and
requires the original private store and lease metadata. It reads committed
SQLite state including WAL, not an immutable snapshot. A missing or destroyed
WAL fails closed; SQLite may rebuild only its derived wal-index.
The final veto runs after file hashing and immediately before rename;
SQLite and the filesystem do not share an atomic transaction. An unrelated
writer or revocation racing that last boundary cannot be ruled out.

`ack` and `start` are **not** offline checks. They require explicit
per-call `allowHostEnvironment: true`, inherit the local environment and
can incur model charges. Coordinated execution uses the embedded coordination
runtime; no additional coordinator executables are required. Assessment
requires a trusted digest-pinned verifier registered at initialization.
Only use an exclusive workspace:
publication checks the base and requires review and explicit commit, but
it cannot prevent an unrelated process from modifying the workspace.

## Reviewed document example

With Rust 1.89 or later, from the repository root:

```sh
cargo run --locked -p orditela-local --bin orditela -- demo
```

The demo starts two deterministic local child processes: the writer formats a
checklist and the reviewer checks the actual proposed bytes. Neither is handed
a store path or a permit. The host performs a real artifact write in a fresh
temporary directory, loses the reply, records a cancellation request, closes
the host, and opens the two stores again. Watch for `in_doubt` while the
receipt is unavailable, then `Completed` with `cancel_requested=true`. The
external write count must still be one after a second recovery. No model, API
key, daemon, or network is needed at runtime. Cargo may download dependencies
on first build; a populated cache also supports `--offline`.

To operate the prototype yourself, choose a **new** directory. No command in
this example replaces an existing workspace:

```sh
cargo build --locked
bin=./target/debug/orditela
state="$(mktemp -d)/state"
"$bin" init "$state"
printf 'A reviewed change.\n' | "$bin" propose "$state" note 0
"$bin" proposal "$state" note
printf 'Read and approved.' | "$bin" comment "$state" note
"$bin" publish "$state" note
"$bin" artifact "$state" note
"$bin" inspect "$state" note
```

`0` is the expected base revision of an empty document. A stale base cannot
overwrite a newer revision. `demo NEW-DIR` keeps the demo databases for later
`inspect NEW-DIR document` and `recover NEW-DIR document`. Run
`cargo test --locked --workspace` for the deterministic engineering checks.
`cancel` records intent; `stop-if-unsent` confirms a stop only when the host
can prove no call was dispatched. `recover` reports unresolved receipt lookup
as `in_doubt` and exits unsuccessfully without resubmitting.

## Hosts and SDKs

`cargo build --locked --workspace` builds the CLI, `orditela-bridge` and
two independent JSON-lines hosts. Start `orditela-local-runtime STATE_DIR`
for SQLite or `orditela-headless-runtime STATE_DIR` for an append-only log.
Create a separate private directory for each host and domain. Only the
trusted operator should control stdin. Each host reads until EOF.

The [TypeScript plugin guide](examples/ts-plugins/README.md) covers the
two hosts, plugin activation, policy changes and receipt lookup. Only load
reviewed code: plugins execute inside the operator's Node process. Keep
the original plugin and receipt store available across restarts.
For the stdio bridge, see the [TypeScript](sdk/typescript/orditela.ts),
[Go](sdk/go/orditela.go) and [Dart](sdk/dart/lib/orditela.dart) clients.

## Deterministic policy graphs

The policy kernel can admit Apache-2.0 deterministic policy graphs instead of
dynamic scripts. Admission is eBPF-like: nondeterministic inputs, recursive
data flow, type errors and worst-case step or memory budget excesses fail
before the graph becomes evaluable, with structured diagnostic codes.
Evaluation consumes only a host-supplied immutable input snapshot and produces
a platform-independent decision digest. See [the policy graph guide](docs/policy-graphs.md).

## Embedding and limits

`orditela-core` has no external dependencies. An embedder supplies a `Journal`
and an `Executor`: the first authorizes and records an effect before dispatch;
the second performs it and can look up its original receipt. Recovery has no
dispatch path. `orditela-local` is the reference implementation: a locked,
single-owner host, scoped participant handles and an independent SQLite
artifact store. The [demo source](crates/orditela-local/src/demo.rs) uses the
same public API available to an embedding application.

Use a private directory: the prototype stores the proposed text, review and
published revisions locally without encryption. A review comment records that
the reviewer responded; its wording does not act as permission to write.

The CLI represents a **trusted local operator** choosing the writer or reviewer
role. The guarantee concerns the operations offered through each participant
handle, not a sandbox against code with access to the operator's files. The
participants are deterministic, not live models. This prototype does not
establish multi-host takeover, a stable wire protocol, native plugin
confinement, or production support.

See the [glossary](GLOSSARY.md) for execution and authority terms.

## Engineering checks

The SDK integration tests require Go, Dart and Node with native TypeScript
support on `PATH`. They launch each example against the Rust bridge.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
node --test sdk/typescript/plugins.test.ts
```

On Windows, run `cargo test --locked -p orditela-sandbox --test winbox`
and `cargo test --locked -p orditela-shell --test shell adp` to check
confinement and named-pipe inspection separately.

[License](LICENSE)
