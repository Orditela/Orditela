# Trusted tool plugins

Run from the repository root with Node supporting native TypeScript (tested
with Node 26). Use an existing offline Cargo cache:

```sh
cargo build --frozen -p orditela-local --bin orditela-local-runtime
cargo build --frozen -p orditela-headless --bin orditela-headless-runtime
node --test sdk/typescript/plugins.test.ts
```

Set `ORDITELA_BIN_DIR` if the two binaries are not in `target/debug`.
The [test](../../sdk/typescript/plugins.test.ts) is a complete client for
both stores. It uses fresh private directories and a separate test executor.
It checks the actual input seen by the executor before and after a live
switch, then reopens the store and resumes work pinned to the previous code.

## Embedding

Only the operator should call `ToolHost` methods. Create a private state
directory first (for example with `mkdtemp`). Start a new client with
`await ToolHost.start(binary, [privateStateDirectory], port)` and always
`await host.close()` in `finally`. The `port` implements two methods:

- `execute(binding, prepared)` performs the authorized effect. Take identity,
  channel, input and scope from the frozen binding, **not** from plugin
  output. Validate the plugin's task-specific suggestions against it. Use
  `binding.effect` as the external receipt key.
- `lookup(binding)` reads independent evidence only, without a new action.
  Return the external receipt's own `{effect, outcome}` strings, or `null`
  for unknown. Do not synthesize a new key for a mismatched receipt.

The host serializes operations; callbacks must not await another command on
the same host. A thrown callback, missing or wrong receipt, or invalid plugin
result leaves the effect `in_doubt`. Use `recover(run)` to query, never a
new `begin` to retry. On a disconnected pipe, reopen and `inspect(run)`
before taking any action.

```ts
await host.open({ domain: "lab", channels: ["a", "b"], allowed: ["a"], ceiling: 2 });
const preserve = "387b8e18b080149c473c6e815016b16ece411e2966eb016cb13a941d1161b9b7";
const trim = "8046cb663cbac3e79d03fbecd74fda68cd32256b9eee010de2a61f32fdb16946";
await host.load("examples/ts-plugins/preserve.mjs", preserve);
await host.activate(preserve, 0);
await host.begin({ run: 1, kind: "call-tool", context: "small", channels: ["a"],
  payload: "  example  ", binding: "lease-1" });
await host.load("examples/ts-plugins/trim.mjs", trim);
await host.activate(trim, 1);
// Revalidate the external lease immediately before executing.
const result = await host.execute(1, "lease-1"); // still preserve, preserves whitespace
await host.activate(preserve, 2); // rollback for future tasks
```

Reopen with the same configuration and load every required digest again;
activation is persistent, code availability is not. `deactivate(generation)`
blocks new selection. `unload(digest)` removes availability, not historical
pins. `revoke(channel)` withdraws authorization, including for old unsent
requests. `grant(channel)` does not renew their old leases. Use `yield(run)`
and `resume(run, binding)` for a checkpoint.

## Trust and policy

Provide reviewed, self-contained JavaScript modules with no external imports,
ambient side effects or mutable global state. The SDK imports verified bytes
in the operator's Node process. The hash identifies the file, **not** its
dependencies; neither hashing nor dynamic import confines code. Node may
retain imported modules after unload. Supply approved hashes separately from
the files; never load code or hashes provided by a task or learned policy.

Export `api = 1` and `prepare(binding)` returning a plain object of string
suggestions, with no keys shadowing the binding. These examples suggest the
selected channel's model and either preserve or trim text. Preparation runs
only for dispatch. It has no receipt or authorization role.

`open` can preauthorize learning for a finite list of `learn` contexts.
`observe` records a trusted independent outcome once per settled run.
`evolve({ expected, training, cases })` references observed runs, not source
code. Inspect `activated`, `measured`, `baseline` and `history(round)` before
reporting an improvement. Each action kind has its own policy in
`(await host.catalog()).policies`. Call `rollback({ expected, policy, kind })`
to revert only that action. Omit `kind` only when unambiguous. Use the
catalog's `policy_generation`, not the plugin `generation`, for policy changes.
New plugin generations start without previously learned preferences; pins
and history survive.
