# Orditela

Orditela is an embeddable Agent OS kernel prototype. The first runnable slice
is a reviewed document: two participants use the same host, but only one can
publish. The host records what it **knows**, even when a write's reply is lost.

## Try it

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

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

On Windows, run `cargo test --locked -p orditela-sandbox --test winbox`
and `cargo test --locked -p orditela-shell --test shell adp` to check
confinement and named-pipe inspection separately.

[License](LICENSE)
