//! Detached execution-plane shim (Docker `containerd-shim` / `live-restore`
//! pattern). An `orditela-shim` daemon owns one execution domain with an
//! independent lifecycle: it is spawned detached from the host's process
//! group so a host exit or blue-green restart never group-signals the
//! controlled workload, and it exposes a durable local endpoint plus an
//! append-only WAL event stream indexed by `EffectId` and a monotonic
//! sequence cursor. A restarted host scans the shim directory, reattaches
//! by `REATTACH <last_seq>` and replays exactly the events past its
//! cursor — never losing and never double-counting a billed effect.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

use orditela_core::EffectId;

/// The socket descriptor a live shim leaves for host discovery.
pub const DESCRIPTOR_EXT: &str = "desc";
/// The append-only event log inside the shim directory.
pub const EVENT_WAL: &str = "events.wal";

/// The durable endpoint name for `id` inside `dir`. POSIX uses a Unix
/// domain socket; the Windows adaptation point binds the same protocol
/// to `\\.\pipe\orditela-<id>` behind this one abstraction.
pub fn endpoint(dir: &Path, id: &str) -> PathBuf {
    #[cfg(unix)]
    {
        dir.join(format!("{id}.sock"))
    }
    #[cfg(windows)]
    {
        // Reserved Windows named-pipe endpoint; the descriptor contract
        // is identical, only the transport binding differs.
        let _ = dir;
        PathBuf::from(format!(r"\\.\pipe\orditela-{id}"))
    }
}

/// A discoverable shim: its daemon pid and the endpoint hosts reattach to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Descriptor {
    pub id: String,
    pub pid: u32,
    pub socket: PathBuf,
}

impl Descriptor {
    fn file(dir: &Path, id: &str) -> PathBuf {
        dir.join(format!("{id}.{DESCRIPTOR_EXT}"))
    }

    /// Record this shim for later host scans. Written after the endpoint
    /// is bound so a discoverable descriptor always resolves to a
    /// listening shim.
    pub fn register(dir: &Path, id: &str, pid: u32, socket: &Path) -> io::Result<Self> {
        let recorded = if socket.is_relative() {
            socket.strip_prefix(dir).unwrap_or(socket)
        } else {
            socket
        };
        let resolved = if recorded.is_relative() {
            dir.join(recorded)
        } else {
            recorded.to_path_buf()
        };
        let descriptor = Descriptor {
            id: id.to_owned(),
            pid,
            socket: resolved,
        };
        let body = format!("pid {pid}\nsocket {}\n", recorded.display());
        fs::write(Self::file(dir, id), body)?;
        Ok(descriptor)
    }

    /// Forget this shim's descriptor; the endpoint file is removed
    /// separately by the transport teardown.
    pub fn unregister(dir: &Path, id: &str) {
        let _ = fs::remove_file(Self::file(dir, id));
    }
}

/// Spawn `program` detached from the caller's process group: on POSIX
/// the child enters its own process group so a group-directed signal
/// against the host never reaches it; on Windows the reserved path
/// creates an equivalent detached process. The daemon starts with a clean
/// environment so one host cannot leak ambient credentials into unrelated
/// detached work. The returned `Child` may be dropped without killing the
/// daemon — dropping a handle is not a stop.
pub fn spawn_detached(program: &Path, args: &[String], dir: &Path) -> io::Result<Child> {
    fs::create_dir_all(dir)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(dir);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        command.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    command.spawn()
}

/// Declarative memory governance delegated through explicit shim options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryGovernanceContract {
    /// Weighted fair-share priority for the delegated workload.
    pub priority_weight: u64,
    /// Bytes reserved for the host outside the delegated workload pool.
    pub host_headroom_bytes: u64,
    /// Declared soft process-tree memory cap.
    pub soft_cap_bytes: u64,
    /// Declared hard process-tree memory cap.
    pub hard_cap_bytes: u64,
}

impl MemoryGovernanceContract {
    /// Resolve a byte value from a CLI parameter or its default.
    pub fn bytes(flag: Option<&str>, default: u64) -> Result<u64, String> {
        match flag {
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| format!("invalid memory byte value {value}")),
            None => Ok(default),
        }
    }

    /// The structured deterministic resource-budget receipt. It contains only
    /// scalar governance facts: no host paths, environment or credentials.
    pub fn receipt_json(&self, resident_bytes: u64, reason: &str) -> String {
        format!(
            "{{\"kind\":\"resource_budget_exceeded\",\"resident_bytes\":{resident_bytes},\"priority_weight\":{},\"host_headroom_bytes\":{},\"soft_cap_bytes\":{},\"hard_cap_bytes\":{},\"reason\":\"{reason}\"}}",
            self.priority_weight,
            self.host_headroom_bytes,
            self.soft_cap_bytes,
            self.hard_cap_bytes
        )
    }
}

/// Every shim descriptor left in `dir`, most recent registration last.
/// A descriptor whose endpoint refuses connections is a dead shim;
/// connecting is the liveness check.
pub fn discover(dir: &Path) -> Vec<Descriptor> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(DESCRIPTOR_EXT) {
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else {
            continue;
        };
        let mut pid = None;
        let mut socket = None;
        for line in body.lines() {
            if let Some(value) = line.strip_prefix("pid ") {
                pid = value.trim().parse::<u32>().ok();
            } else if let Some(value) = line.strip_prefix("socket ") {
                socket = Some(PathBuf::from(value.trim()));
            }
        }
        if let (Some(pid), Some(socket)) = (pid, socket) {
            let socket = if socket.is_relative() {
                dir.join(socket)
            } else {
                socket
            };
            found.push(Descriptor {
                id: path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                pid,
                socket,
            });
        }
    }
    found
}

/// One durable shim event: its monotonic sequence, the effect identity
/// it belongs to, its kind and opaque payload. Run-scoped output uses
/// ordinal `0`; dispatched effects use their real ordinal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub seq: u64,
    pub effect: EffectId,
    pub kind: EventKind,
    pub payload: Vec<u8>,
}

/// The durable meaning of one event in the WAL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// Run-scoped output (tokens, logs, progress).
    Output,
    /// The effect's reply was lost; the external outcome is unprovable.
    InDoubt,
    /// The effect's original receipt was found and settled — once.
    Settled,
    /// The workload finished; the stream ends after this event.
    Finished,
}

impl EventKind {
    fn tag(self) -> &'static str {
        match self {
            EventKind::Output => "output",
            EventKind::InDoubt => "indoubt",
            EventKind::Settled => "settled",
            EventKind::Finished => "finished",
        }
    }

    fn from(tag: &str) -> Option<Self> {
        match tag {
            "output" => Some(EventKind::Output),
            "indoubt" => Some(EventKind::InDoubt),
            "settled" => Some(EventKind::Settled),
            "finished" => Some(EventKind::Finished),
            _ => None,
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if text == "-" {
        return Some(Vec::new());
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn hex_field(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_owned()
    } else {
        hex_encode(bytes)
    }
}

/// The one-line WAL/stream encoding of `event`.
pub fn encode_event(event: &Event) -> String {
    format!(
        "EVENT {} {} {} {} {} {} {}",
        event.seq,
        hex_field(event.effect.domain.as_bytes()),
        event.effect.run,
        event.effect.attempt,
        event.effect.ordinal,
        event.kind.tag(),
        hex_field(&event.payload),
    )
}

/// The inverse of [`encode_event`]; anything malformed is `None`.
pub fn decode_event(line: &str) -> Option<Event> {
    let parts: Vec<&str> = line.split(' ').collect();
    let ["EVENT", seq, domain, run, attempt, ordinal, kind, payload] = parts.as_slice() else {
        return None;
    };
    Some(Event {
        seq: seq.parse().ok()?,
        effect: EffectId {
            domain: String::from_utf8(hex_decode(domain)?).ok()?,
            run: run.parse().ok()?,
            attempt: attempt.parse().ok()?,
            ordinal: ordinal.parse().ok()?,
        },
        kind: EventKind::from(kind)?,
        payload: hex_decode(payload)?,
    })
}

/// The shim's append-only event log. Every event is persisted before it
/// is broadcast, so a reattaching host always replays a prefix-stable,
/// gap-free sequence.
pub struct Wal {
    file: File,
}

impl Wal {
    /// Open (creating if needed) `dir/events.wal` and return every
    /// complete recorded event. A torn tail is truncated at recovery.
    pub fn open(dir: &Path) -> io::Result<(Self, Vec<Event>)> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(EVENT_WAL))?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let complete = match text.rfind('\n') {
            Some(end) => end + 1,
            None => 0,
        };
        let events: Vec<Event> = text[..complete].lines().filter_map(decode_event).collect();
        if complete < text.len() {
            file.set_len(complete as u64)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok((Wal { file }, events))
    }

    /// Persist one event before it is broadcast.
    pub fn append(&mut self, event: &Event) -> io::Result<()> {
        self.file
            .write_all(encode_event(event).as_bytes())
            .and_then(|()| self.file.write_all(b"\n"))
            .and_then(|()| self.file.sync_data())
    }
}

/// A host-side attachment to one live shim endpoint. `attach` carries
/// the caller's last acknowledged sequence cursor; the shim replays
/// exactly the events past it and then streams live output.
pub struct Attachment {
    reader: BufReader<Box<dyn Read + Send>>,
}

impl Attachment {
    /// Connect to the shim's endpoint and reattach at `last_seq`.
    /// Connecting is also the liveness check: a descriptor whose socket
    /// refuses is a dead shim.
    #[cfg(unix)]
    pub fn attach(descriptor: &Descriptor, last_seq: u64) -> io::Result<Self> {
        let mut stream = UnixStream::connect(&descriptor.socket)?;
        stream.write_all(format!("ATTACH {last_seq}\n").as_bytes())?;
        stream.flush()?;
        Ok(Self {
            reader: BufReader::new(Box::new(stream)),
        })
    }

    /// The Windows endpoint: the same `ATTACH`/`REATTACH` protocol over
    /// `\\.\pipe\orditela-<id>`. A named pipe is a filesystem object on
    /// Windows, so the safe `File` surface connects it — no ambient
    /// transport fallback.
    #[cfg(windows)]
    pub fn attach(descriptor: &Descriptor, last_seq: u64) -> io::Result<Self> {
        let mut stream = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&descriptor.socket)?;
        stream.write_all(format!("ATTACH {last_seq}\n").as_bytes())?;
        stream.flush()?;
        Ok(Self {
            reader: BufReader::new(Box::new(stream)),
        })
    }

    /// The next replayed or live event; `Ok(None)` is the end of the
    /// workload's stream. `END` terminates the stream cleanly.
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        let mut line = String::new();
        loop {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    let line = line.trim_end_matches(['\n', '\r']);
                    if line == "END" {
                        return Ok(None);
                    }
                    if let Some(event) = decode_event(line) {
                        return Ok(Some(event));
                    }
                    // An unparseable line is skipped, never fabricated.
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Exactly-once event assembly across reattach cycles. Replayed events
/// are deduplicated by their monotonic sequence cursor; the collector
/// itself infers nothing.
#[derive(Default)]
pub struct Collector {
    seen: BTreeSet<u64>,
    events: Vec<Event>,
}

impl Collector {
    /// An empty collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Offer one event; `true` when it was not already delivered.
    pub fn offer(&mut self, event: Event) -> bool {
        if self.seen.insert(event.seq) {
            self.events.push(event);
            true
        } else {
            false
        }
    }

    /// The largest sequence cursor delivered so far — the reattach point.
    pub fn cursor(&self) -> u64 {
        self.seen.iter().next_back().copied().unwrap_or(0)
    }

    /// Every distinct event, in sequence order of arrival.
    pub fn events(&self) -> &[Event] {
        &self.events
    }
}
