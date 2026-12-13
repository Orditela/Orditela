//! `orditela-standby`: the sterile standby worker. It is spawned with an
//! empty environment and no arguments; it reads one specialization
//! manifest from stdin, installs the declared OS sandbox profile and
//! `exec`s the confined command in place — a one-way barrier it can
//! never return across.
#![forbid(unsafe_code)]

use std::io::Read;
use std::process::{Command, ExitCode};

use orditela_sandbox::{Adapter, Domain, manifest, platform};

fn run() -> Result<Command, ()> {
    // Block on the single specialization descriptor.
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(|_| ())?;
    let manifest = manifest::decode(&text).ok_or(())?;
    let domain = match manifest.writable_root {
        Some(root) => Domain::writable(root, manifest.env).map_err(|_| ())?,
        None => Domain::read_only(),
    };
    let adapter = platform().map_err(|_| ())?;
    let mut target = Command::new(&manifest.program);
    target.args(&manifest.args);
    Ok(adapter.wrap_with_resource_owner(manifest.spec, &domain, &target, std::process::id()))
}

fn main() -> ExitCode {
    match run() {
        Ok(mut confined) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt as _;
                // execve in place: fresh image, fresh ASLR, the sterile
                // helper is gone — the barrier is truly one-way.
                let _ = confined.exec();
                ExitCode::from(70)
            }
            #[cfg(not(unix))]
            {
                // Windows adaptation: no in-place exec; spawn the confined
                // command and mirror its exit — the standby worker still
                // specializes exactly once and never recycles.
                match confined.status() {
                    Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
                    Err(_) => ExitCode::from(70),
                }
            }
        }
        Err(()) => ExitCode::from(64),
    }
}
