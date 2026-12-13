//! `orditela-darwin-guard`: the macOS process-tree resource guard. It is
//! the only macOS target in this crate that touches raw libproc, sysctl and
//! process-group interfaces. The guard itself stays outside the Seatbelt
//! sandbox, launches the already-confined workload as a process-group leader,
//! measures every descendant by physical footprint, applies duty-cycled
//! SIGSTOP/SIGCONT throttling at the soft cap, and deterministically reaps
//! the complete tree at this tree's hard-cap or process-count boundary.
//! Host-wide critical pressure is routed through the governor's victim
//! selection instead of autonomous per-guard eviction.
#![deny(unsafe_code)]

#[cfg(target_os = "macos")]
#[path = "darwin_guard/macos.rs"]
mod macos;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    {
        macos::main()
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("orditela-darwin-guard: this OS has no Darwin process guard");
        ExitCode::from(64)
    }
}
