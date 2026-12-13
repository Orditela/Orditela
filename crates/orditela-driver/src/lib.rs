//! Negotiated local-process driver HAL. A driver session is bound to one
//! authority domain: version and capability negotiation completes before
//! any effect may dispatch, and the wire protocol carries only scalars and
//! byte strings — no host-internal credential, permit, capability handle
//! or ledger row is representable. An unprovable terminal state — lost
//! reply, unknown stop reason, mismatched identity — leaves the effect in
//! doubt; it is never rewritten to success.
#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod wire;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{BufReader, Write as _};
use std::marker::PhantomData;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use orditela_core::{EffectId, Executor, Invocation, Receipt};

pub use wire::{Binary, Line, Wire};
use wire::{Reply, Request};

/// Capabilities the host requires of every driver session.
pub const REQUIRED: &[&str] = &["execute", "lookup"];

/// What both peers agreed before any side effect: the wire version and
/// the capability set the child will honor — never the requested ceiling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub version: u16,
    pub capabilities: BTreeSet<String>,
}

/// Why a driver session was refused before any side effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Negotiate {
    /// The child could not be spawned or its pipes opened.
    Spawn,
    /// The child explicitly refused the offered contract.
    Refused,
    /// The child answered outside the offered version range.
    Version,
    /// The child does not honor the required capability set.
    Capability,
    /// The child spoke no dialect we understand or closed early.
    Protocol,
}

impl std::fmt::Display for Negotiate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Negotiate::Spawn => "driver process could not be spawned",
            Negotiate::Refused => "driver refused the offered contract",
            Negotiate::Version => "driver answered outside the offered version range",
            Negotiate::Capability => "driver does not honor the required capabilities",
            Negotiate::Protocol => "driver spoke an unrecognizable dialect",
        })
    }
}

impl std::error::Error for Negotiate {}

/// A wire-level effect request: scalars and payload bytes only. No
/// host-internal credential, permit, ledger row or domain locator crosses
/// the driver boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Call {
    /// The effect kind the driver protocol carries (e.g. `publish`).
    pub kind: String,
    /// Opaque payload bytes for the driver.
    pub payload: Vec<u8>,
}

/// A negotiated native driver: an `Executor` whose session records what
/// version and capability negotiation actually agreed.
pub trait Driver: Executor<Call, Vec<u8>> {
    /// What negotiation agreed — never the requested ceiling.
    fn session(&self) -> &Session;
}

/// One immutable driver package: the launch spec plus the `generation`
/// label audit and rollback reason about. A package owns no session —
/// every spawn negotiates fresh — and it holds no effect state: the
/// effect namespace is the host's durable ledger, so replacing the
/// package mid-flight never strands an `InDoubt` effect.
pub struct Package {
    generation: u64,
    program: PathBuf,
    args: Vec<std::ffi::OsString>,
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
}

impl Package {
    /// A package launching `program` as generation `generation`.
    pub fn new(generation: u64, program: impl Into<PathBuf>) -> Self {
        Self {
            generation,
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }

    /// The package generation label.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Append one launch argument.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Append one launch-time environment pair.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.env
            .push((key.as_ref().to_os_string(), value.as_ref().to_os_string()));
        self
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        for (key, value) in &self.env {
            command.env(key, value);
        }
        command
    }
}

/// The constrained package catalog: exactly one active driver package at
/// a time. `replace` swaps the launch spec — a real package replacement —
/// but the effect namespace is unchanged: in-flight `InDoubt` effects
/// keep their original `EffectId`, and the replacement session's
/// read-only `lookup` settles them without ever re-performing the
/// external write.
pub struct Catalog<W: Wire> {
    active: Package,
    wire: PhantomData<W>,
}

impl<W: Wire> Catalog<W> {
    /// A catalog whose active package is `package`.
    pub fn new(package: Package) -> Self {
        Self {
            active: package,
            wire: PhantomData,
        }
    }

    /// The active package generation.
    pub fn generation(&self) -> u64 {
        self.active.generation()
    }

    /// Swap in `package`, returning the superseded generation. The swap
    /// touches no session and no effect — only future `open` calls.
    pub fn replace(&mut self, package: Package) -> u64 {
        std::mem::replace(&mut self.active, package).generation()
    }

    /// Spawn and negotiate a session on the active package. Negotiation
    /// is the constraint gate: a replacement that cannot honor the
    /// required contract fails closed before any side effect.
    pub fn open(&self) -> Result<ProcessDriver<W>, Negotiate> {
        ProcessDriver::<W>::spawn(self.active.command())
    }
}

/// A local-process driver over wire dialect `W`. The child is negotiated
/// at spawn, serves sequential performs and lookups on its pipes, and is
/// killed when the driver drops.
pub struct ProcessDriver<W: Wire> {
    session: Session,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    child: Child,
    alive: bool,
    wire: PhantomData<W>,
}

/// A driver speaking the text `line` protocol.
pub type LineDriver = ProcessDriver<Line>;
/// A driver speaking the length-prefixed `binary` protocol.
pub type BinaryDriver = ProcessDriver<Binary>;

impl<W: Wire> ProcessDriver<W> {
    /// Spawn `command`, negotiate version and capabilities, and only then
    /// return a session that may dispatch. Every refusal happens before
    /// any side effect.
    pub fn spawn(mut command: Command) -> Result<Self, Negotiate> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|_| Negotiate::Spawn)?;
        let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
            (Some(stdin), Some(stdout)) => (stdin, BufReader::new(stdout)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Negotiate::Spawn);
            }
        };
        let mut driver = Self {
            session: Session {
                version: 0,
                capabilities: BTreeSet::new(),
            },
            stdin,
            stdout,
            child,
            alive: true,
            wire: PhantomData,
        };
        match driver.handshake() {
            Ok(session) => driver.session = session,
            Err(error) => {
                let _ = driver.child.kill();
                let _ = driver.child.wait();
                return Err(error);
            }
        }
        Ok(driver)
    }

    /// The offered contract: exactly this dialect's version plus the
    /// required capability set. Anything else fails closed.
    fn handshake(&mut self) -> Result<Session, Negotiate> {
        let caps: Vec<String> = REQUIRED.iter().map(|cap| (*cap).to_owned()).collect();
        self.request(&Request::Hello {
            min: W::VERSION,
            max: W::VERSION,
            caps,
        })
        .map_err(|_| Negotiate::Protocol)?;
        match W::read_reply(&mut self.stdout) {
            Ok(Some(Reply::Welcome { version, caps })) => {
                if version != W::VERSION {
                    return Err(Negotiate::Version);
                }
                let capabilities: BTreeSet<String> = caps.into_iter().collect();
                if !REQUIRED.iter().all(|cap| capabilities.contains(*cap)) {
                    return Err(Negotiate::Capability);
                }
                Ok(Session {
                    version,
                    capabilities,
                })
            }
            Ok(Some(Reply::Refuse { .. })) => Err(Negotiate::Refused),
            _ => Err(Negotiate::Protocol),
        }
    }

    fn request(&mut self, request: &Request) -> std::io::Result<()> {
        W::write_request(&mut self.stdin, request)?;
        self.stdin.flush()
    }

    fn answer(&mut self) -> std::io::Result<Option<Reply>> {
        W::read_reply(&mut self.stdout)
    }
}

impl<W: Wire> Driver for ProcessDriver<W> {
    fn session(&self) -> &Session {
        &self.session
    }
}

impl<W: Wire> Executor<Call, Vec<u8>> for ProcessDriver<W> {
    /// Send one effect and await its first-hand outcome. `None` is a lost
    /// or unprovable outcome — an unknown `STOP` reason, a mismatched
    /// receipt identity, a dead pipe — never a retry instruction and
    /// never rewritten to success.
    fn execute(&mut self, operation: &Invocation<Call>) -> Option<Receipt<Vec<u8>>> {
        if !self.alive {
            return None;
        }
        let send = self.request(&Request::Perform {
            run: operation.id.run,
            attempt: operation.id.attempt,
            ordinal: operation.id.ordinal,
            kind: operation.payload.kind.clone(),
            payload: operation.payload.payload.clone(),
        });
        let reply = send.and_then(|()| self.answer());
        match reply {
            Ok(Some(Reply::Done {
                run,
                attempt,
                ordinal,
                outcome,
            })) if (run, attempt, ordinal)
                == (operation.id.run, operation.id.attempt, operation.id.ordinal) =>
            {
                Some(Receipt {
                    id: operation.id.clone(),
                    outcome,
                })
            }
            _ => {
                self.alive = false;
                None
            }
        }
    }

    /// Read-only receipt lookup by the complete original effect identity.
    /// A `Miss` is a definitive absence; a lost or garbled reply leaves
    /// the effect unproven.
    fn lookup(&mut self, id: &EffectId) -> Option<Receipt<Vec<u8>>> {
        if !self.alive {
            return None;
        }
        let send = self.request(&Request::Lookup {
            run: id.run,
            attempt: id.attempt,
            ordinal: id.ordinal,
        });
        let reply = send.and_then(|()| self.answer());
        match reply {
            Ok(Some(Reply::Receipt {
                run,
                attempt,
                ordinal,
                outcome,
            })) if (run, attempt, ordinal) == (id.run, id.attempt, id.ordinal) => Some(Receipt {
                id: id.clone(),
                outcome,
            }),
            Ok(Some(Reply::Miss { .. })) => None,
            Ok(_) => {
                self.alive = false;
                None
            }
            _ => {
                self.alive = false;
                None
            }
        }
    }
}

impl<W: Wire> Drop for ProcessDriver<W> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
