# Orditela: compose local capabilities

Start with the [capability index](capabilities.md) for connection status.
The [CLI](../README.md) and [a separate Rust host](../crates/orditela-local/examples/seal_source.rs)
use the same `write` unit. The second host registers `seal` in its own
registry, chaining `write` with the independently usable `verify` extension.
No Agent or network service is needed for this workflow.

## Build and use

Use a trusted macOS or Linux machine, Rust 2024 (this package was checked on
Apple silicon with Rust 1.100.1), a C toolchain and the locked crates already
in the Cargo cache. From the extracted source root:

```sh
tmp=$(mktemp -d)
cargo build --offline --locked -j 1 --target-dir "$tmp/build" \
  -p orditela-local --bin orditela --example seal_source
bin="$tmp/build/debug/orditela"
second="$tmp/build/debug/examples/seal_source"
"$bin" integrity list
"$bin" integrity hash README.md
ORDITELA_SHA256=ring "$bin" integrity hash README.md
"$bin" integrity verify .
```

`check` needs a trusted AOR 0.2.0 (`aor-runtime` package). `write` and `seal`
also need Acativa 0.3.0 and `/usr/bin/sqlite3` for a fresh private database.
`lookup` of a successful write uses Acativa. Point `ORDITELA_AOR_BIN` and
`ORDITELA_ACATIVA_BIN` at verified absolute executable paths or use a trusted
PATH. Binaries, credentials and dependency caches are not in the archive.

```sh
cp -R docs "$tmp/first"
cp -R docs "$tmp/second"
"$bin" integrity check "$tmp/first"
"$bin" integrity write "$tmp/job-a" "$tmp/first"
"$bin" integrity lookup "$tmp/job-a"
ORDITELA_SHA256=ring "$second" "$tmp/second" "$tmp/job-b"
"$bin" integrity lookup "$tmp/job-b"
cmp "$tmp/first/SHA256SUMS" "$tmp/second/SHA256SUMS"
"$bin" integrity verify "$tmp/first"
```

The operator grants read access to the named tree, and `write` alone grants
a request to publish its `SHA256SUMS`. Use only shareable files and exclusive
local roots. Supply a **new** state directory outside the source, with an
existing parent. A pre-existing manifest needs its exact previous SHA-256
as the last `write` argument, after ROOT. Omission means create only.
`manifest ROOT` prints the proposed bytes without writing or claiming.
The sorted list excludes its own root manifest and root `.git` and `target`
directories. It accepts regular single-link files with UTF-8 relative names,
including the root `.gitignore`. Symlinks, other hidden paths, control
characters, colons, backslashes and empty trees are rejected. `verify`
compares the entire list and all digests, so extra files count as changes.

## Small Rust contract

[`Capability<I, O>`](../crates/orditela-sdk/src/capability.rs) is a trusted
in-process function `I -> io::Result<O>`. `then` passes only successful
outputs to its next function. `Registry::get` checks both types, and duplicate
names, unknown names or wrong contracts fail. This is a local source API,
not a dynamic plugin ABI or a sandbox. Only register code you trust.

| Name | Rust input → output | Permission / meaning |
|---|---|---|
| `hash` | `Vec<u8> → String` | Lowercase SHA-256; no file access by the function |
| `manifest` | `PathBuf → Manifest` | Reads a tree; returns canonical contents and count |
| `check` | `Source → CheckedFile` | AOR resource decision and local directory lock, no claim |
| `write` | `Write → Product` | Original Runtime dispatch, Acativa claim, conditional install and verified receipt |
| `lookup` | `PathBuf → Value` | Checks original SDK and Acativa receipts by private state, not today's tree |
| `verify` | `PathBuf → Value` | Independently checks the current manifest, no publishing |

For replacement, select `ORDITELA_SHA256=sha2` (default) or `ring` before
constructing the registry. Both consume identical bytes. This changes the
source-file digest implementation, not the authority or receipt format.
Another host may register its own `Capability<Vec<u8>, String>` as `hash`
in an empty `Registry`, then call `orditela_local::integrity::register` and
`orditela_local::integrity::verification::register`. Build a new registry
when switching providers; existing compositions retain their bindings.

To add a capability, implement and register it in your own Rust module.
Obtain the existing input capability with `registry.get`, append a typed
`Capability::new` with `.then`, and register the result. Call it directly
from your host with `.get(...)?` and `.call(...)`. See the
[verification extension](../crates/orditela-local/src/integrity/verification.rs)
and the separate host above. New names are local to the registering host;
they do not become public CLI commands automatically.

## Authority and recovery

[The publishing adapter](../crates/orditela-local/src/integrity/publish.rs)
uses one private LocalHost per job. It asks AOR to check a resource list
derived from actual lock contention. The gate holds the lock through install.
Acativa checks the original command and attempt; the SDK reserves the effect
before the file operation. The source list is rechecked before dispatch.
A lock conflict or wrong base stops the job without publishing. A nonzero
exit is not in general proof of no write: installation, receipt settlement
or a later `seal` verification can fail separately.

Keep the original private state. `lookup STATE` returns the original receipt
only if both records agree. It never submits, claims or installs. Use
`verify ROOT` for current bytes. If evidence is missing, including an
unconfirmed install or incomplete settlement, preserve the state for
reconciliation; do not try again with another state directory. This adapter
does not automatically repair missing receipts. Locks are advisory and
SQLite and the filesystem do not share an atomic transaction.
