//! `orditela-winbox`: the Windows confiner. It is the single-process
//! specialization point the adapter wraps a placement into: it derives
//! a deterministic `AppContainer` SID for the isolation domain, grants
//! it the domain's writable root through a DACL entry, creates a
//! `Job Object` with `KILL_ON_JOB_CLOSE` (and `ACTIVE_PROCESS` = 1 when
//! child processes are denied), spawns the target suspended with the
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` attribute, assigns it
//! to the job before resume, and forwards its exit code. `--probe` runs
//! the same machinery against confined copies of itself and reports
//! which primitives the OS actually enforced, so the adapter's
//! `enforces` fails closed on facts rather than configuration.
#![deny(unsafe_code)]

#[cfg(windows)]
#[path = "winbox/windows.rs"]
mod win;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        win::main()
    }
    #[cfg(not(windows))]
    {
        eprintln!("orditela-winbox: this OS has no AppContainer confiner");
        ExitCode::from(64)
    }
}
