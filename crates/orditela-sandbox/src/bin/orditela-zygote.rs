//! `orditela-zygote`: the Linux confiner. It is the single-process,
//! single-threaded specialization point the `orditela-standby` sterile
//! worker `exec`s into: it enters fresh user/mount/network namespaces,
//! installs a Landlock read-only-root ruleset and a seccomp-bpf deny
//! filter for the declared isolation dimensions, then `execve`s the
//! target in place — a fresh image with independent ASLR, never a
//! `fork`-shared address space, and no path back. `--probe` runs the
//! same primitives as a live self-check and reports which of them the
//! running kernel actually enforced, so the adapter's `enforces` can
//! fail closed on facts rather than configuration.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "zygote/linux.rs"]
mod linux;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::main()
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("orditela-zygote: this OS has no zygote confiner");
        ExitCode::from(64)
    }
}
