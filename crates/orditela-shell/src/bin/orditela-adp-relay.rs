//! `orditela-adp-relay`: the Windows named-pipe transport helper for
//! the ADP inspection socket. The ADP server lives inside the host
//! process and the `orditela-shell` library stays `unsafe`-free, so
//! this helper owns the `CreateNamedPipeW` boundary: it binds the
//! public `\\.\pipe\` endpoint clients connect to, creates a matching
//! upstream pipe instance the host's `AdpServer` waits on, and pumps
//! bytes between the two — the line protocol itself is never touched
//! here. Used only through `AdpServer::start` on Windows.
#![deny(unsafe_code)]

#[cfg(windows)]
#[path = "adp_relay/windows.rs"]
mod win;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        win::main()
    }
    #[cfg(not(windows))]
    {
        eprintln!("orditela-adp-relay: named pipes exist only on Windows");
        ExitCode::from(64)
    }
}
