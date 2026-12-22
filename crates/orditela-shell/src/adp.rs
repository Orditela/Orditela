//! The Agent DevTools Protocol (`ADP`): a typed local inspection
//! socket — the CDP analogue — over the session's [`Shared`] state.
//! One Unix-socket line protocol carries live Execution Tree
//! inspection (`TREE`), the W3C causal trace (`TRACE`, `WATCH`),
//! interactive Steer breakpoints (`STEER`), and the deterministic
//! offline-replay trace (`REPLAY`). Memory governance is exposed through
//! redacted `MemoryBudgetUpdated`, `MemoryPressureAction`, and
//! `ResourceBudgetExceeded` span records in that trace stream.
//!
//! Wire protocol (all hex fields are lowercase-hex UTF-8):
//!
//! ```text
//! HELLO <ver>                         -> WELCOME <ver> | REFUSE <why>
//! TREE                                -> FRAME <id> <parent|-> <state> <rights> <cancel> ... END
//! TRACE <after_seq>                   -> SPAN ...* END   (replay backlog past cursor)
//! WATCH                               -> live SPAN ... until disconnect
//! STEER ARM | STEER DISARM            -> OK
//! STEER LIST                          -> PARKED <key>* END
//! STEER <key> RESUME | STEER <key> DENY -> OK | ERR <why>
//! REPLAY                              -> EFFECT <domain> <run> <attempt> <ord> <settled|indoubt> <hex>* END
//! QUIT                                -> END
//! ```
#[cfg(any(unix, windows))]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(any(unix, windows))]
use std::path::{Path, PathBuf};
#[cfg(any(unix, windows))]
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(unix, windows))]
use std::thread::JoinHandle;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

#[cfg(windows)]
use std::fs::OpenOptions;
#[cfg(windows)]
use std::process::{Child, Stdio};
#[cfg(windows)]
use std::time::Duration;

#[cfg(any(unix, windows))]
use orditela_core::{Effect, FrameState};

#[cfg(any(unix, windows))]
use crate::steer::Decision;
#[cfg(any(unix, windows))]
use crate::{Shared, cap::hex_encode};

/// The ADP protocol revision this server speaks.
#[cfg(any(unix, windows))]
pub const ADP_VERSION: u32 = 1;

/// A live ADP server: a background accept loop on the platform
/// inspection transport — a Unix socket on POSIX, a `\\.\pipe\`
/// endpoint relayed to an upstream pipe on Windows. Dropping it stops
/// accepting; in-flight connections finish.
#[cfg(unix)]
pub struct AdpServer {
    socket: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl AdpServer {
    /// Bind the inspection socket and start serving `shared`.
    pub fn start(socket: &Path, shared: Arc<Shared>) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(socket);
        let listener = UnixListener::bind(socket)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let accept = {
            let shutdown = shutdown.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        continue;
                    };
                    let shared = shared.clone();
                    std::thread::spawn(move || {
                        let _ = serve(stream, &shared);
                    });
                }
            })
        };
        Ok(AdpServer {
            socket: socket.to_path_buf(),
            shutdown,
            accept: Some(accept),
        })
    }

    /// The bound socket path clients connect to.
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

#[cfg(unix)]
impl Drop for AdpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.socket.to_str().map(UnixStream::connect);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// The Windows `AdpServer`: the library cannot host `CreateNamedPipeW`
/// — it is `unsafe`-free — so the endpoint is delegated to the
/// `orditela-adp-relay` helper binary. The relay owns the public
/// `\\.\pipe\` endpoint and, per client, a paired upstream pipe
/// instance; this side simply opens the upstream pipe as a `File`
/// client and runs the identical line protocol over it.
#[cfg(windows)]
pub struct AdpServer {
    public: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    relay: Option<Child>,
}

/// `ERROR_FILE_NOT_FOUND` and `ERROR_PIPE_BUSY`: the upstream instance
/// is not accepting yet — the relay binds it lazily per client.
#[cfg(windows)]
const RETRYABLE: [i32; 2] = [2, 231];

#[cfg(windows)]
fn pipe_names(socket: &Path) -> (PathBuf, PathBuf) {
    let text = socket.display().to_string();
    let public = if text.starts_with(r"\\.\pipe\") {
        text
    } else {
        format!(r"\\.\pipe\{text}")
    };
    (
        PathBuf::from(&public),
        PathBuf::from(format!("{public}-upstream")),
    )
}

/// Locate the relay helper: first a sibling
/// of the running executable, then `PATH` — the same discovery the
/// confiner helpers use.
#[cfg(windows)]
fn relay_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        for name in ["orditela-adp-relay.exe", "orditela-adp-relay"] {
            let sibling = exe.with_file_name(name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .flat_map(|dir| {
                [
                    dir.join("orditela-adp-relay.exe"),
                    dir.join("orditela-adp-relay"),
                ]
            })
            .find(|candidate| candidate.is_file())
    })
}

#[cfg(windows)]
impl AdpServer {
    /// Bind the inspection endpoint and start serving `shared`.
    /// `socket` is the pipe name; `\\.\pipe\` is prepended when absent.
    /// Fails closed: without the relay helper there is no listener.
    pub fn start(socket: &Path, shared: Arc<Shared>) -> std::io::Result<Self> {
        let binary = relay_binary().ok_or_else(|| {
            std::io::Error::other("orditela-adp-relay helper is not discoverable")
        })?;
        Self::start_with_relay(socket, shared, &binary)
    }

    /// Bind a Windows pipe using an explicitly selected relay executable.
    pub fn start_with_relay(
        socket: &Path,
        shared: Arc<Shared>,
        binary: &Path,
    ) -> std::io::Result<Self> {
        let (public, upstream) = pipe_names(socket);
        let relay = std::process::Command::new(binary)
            .arg(&public)
            .arg(&upstream)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let accept = {
            let shutdown = shutdown.clone();
            std::thread::spawn(move || {
                while !shutdown.load(Ordering::SeqCst) {
                    match OpenOptions::new().read(true).write(true).open(&upstream) {
                        Ok(stream) => {
                            let shared = shared.clone();
                            std::thread::spawn(move || {
                                let _ = serve(stream, &shared);
                            });
                        }
                        Err(error) if RETRYABLE.contains(&error.raw_os_error().unwrap_or(-1)) => {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Ok(AdpServer {
            public,
            shutdown,
            accept: Some(accept),
            relay: Some(relay),
        })
    }

    /// The bound public pipe name clients connect to.
    pub fn socket(&self) -> &Path {
        &self.public
    }
}

#[cfg(windows)]
impl Drop for AdpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(mut relay) = self.relay.take() {
            let _ = relay.kill();
            let _ = relay.wait();
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

#[cfg(any(unix, windows))]
fn serve<S: Read + Write>(mut stream: S, shared: &Arc<Shared>) -> std::io::Result<()> {
    let mut request = String::new();
    let mut reader = BufReader::new(&mut stream);
    let mut watching = false;
    let mut receiver = None;
    loop {
        request.clear();
        if reader.read_line(&mut request)? == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = request.split_whitespace().collect();
        match parts.as_slice() {
            ["HELLO", version] => {
                if version.parse::<u32>() == Ok(ADP_VERSION) {
                    write_line(reader.get_mut(), &format!("WELCOME {ADP_VERSION}"))?;
                } else {
                    write_line(reader.get_mut(), "REFUSE version")?;
                }
            }
            ["TREE"] => {
                let snapshot = shared.tree.lock().unwrap().snapshot();
                for frame in &snapshot {
                    let parent = frame
                        .parent
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "-".to_owned());
                    let state = match frame.state {
                        FrameState::Active => "active",
                        FrameState::Suspended => "suspended",
                        FrameState::Closed => "closed",
                    };
                    let waits: Vec<String> =
                        frame.waits_on.iter().map(|id| id.to_string()).collect();
                    write_line(
                        reader.get_mut(),
                        &format!(
                            "FRAME {} {} {} {} {} {}",
                            frame.id,
                            parent,
                            state,
                            frame.rights.0,
                            frame.cancel_requested as u8,
                            waits.join(",")
                        ),
                    )?;
                }
                write_line(reader.get_mut(), "END")?;
            }
            ["TRACE", after] => {
                let after: u64 = after.parse().unwrap_or(0);
                for span in shared.spans.lock().unwrap().after(after) {
                    write_line(reader.get_mut(), &span.encode())?;
                }
                write_line(reader.get_mut(), "END")?;
            }
            ["WATCH"] => {
                let (sender, recv) = std::sync::mpsc::channel();
                shared.watchers.lock().unwrap().push(sender);
                watching = true;
                receiver = Some(recv);
                // Replay nothing; WATCH is live-only after subscribe.
                write_line(reader.get_mut(), "OK")?;
            }
            ["STEER", "ARM"] => {
                shared.steer.arm();
                write_line(reader.get_mut(), "OK")?;
            }
            ["STEER", "DISARM"] => {
                shared.steer.disarm();
                write_line(reader.get_mut(), "OK")?;
            }
            ["STEER", "LIST"] => {
                for key in shared.steer.parked() {
                    write_line(reader.get_mut(), &format!("PARKED {key}"))?;
                }
                write_line(reader.get_mut(), "END")?;
            }
            ["STEER", key, decision] => {
                let decision = match *decision {
                    "RESUME" => Some(Decision::Resume),
                    "DENY" => Some(Decision::Deny),
                    _ => None,
                };
                match decision {
                    Some(decision) => {
                        shared.steer.decide(key, decision);
                        write_line(reader.get_mut(), "OK")?;
                    }
                    None => write_line(reader.get_mut(), "ERR unknown-decision")?,
                }
            }
            ["REPLAY"] => {
                for (id, effect) in shared.spans.lock().unwrap().trace() {
                    let (state, payload) = match &effect {
                        Effect::Settled(receipt) => ("settled", hex_encode(&receipt.outcome)),
                        Effect::InDoubt(_) => ("indoubt", "-".to_owned()),
                        Effect::Unsent => ("unsent", "-".to_owned()),
                    };
                    write_line(
                        reader.get_mut(),
                        &format!(
                            "EFFECT {} {} {} {} {} {}",
                            hex_encode(id.domain.as_bytes()),
                            id.run,
                            id.attempt,
                            id.ordinal,
                            state,
                            payload
                        ),
                    )?;
                }
                write_line(reader.get_mut(), "END")?;
            }
            ["QUIT"] => {
                write_line(reader.get_mut(), "END")?;
                return Ok(());
            }
            _ => {
                if watching {
                    // While subscribed, the connection is a one-way
                    // span stream; commands are ignored until it ends.
                    continue;
                }
                write_line(reader.get_mut(), "ERR unknown-command")?;
            }
        }
        if let Some(recv) = &receiver {
            // After WATCH the stream becomes a live span feed; any
            // further input is ignored and the feed ends when the
            // client disconnects or the session drops.
            while let Ok(span) = recv.recv() {
                if write_line(reader.get_mut(), &span.encode()).is_err() {
                    return Ok(());
                }
            }
            return Ok(());
        }
    }
}

#[cfg(any(unix, windows))]
fn write_line<S: Write>(stream: &mut S, line: &str) -> std::io::Result<()> {
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()
}
