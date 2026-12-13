//! `CapManifest`: the declarative, statically checked capability
//! contract a derivative application declares — the Electron
//! `contextIsolation` + `contextBridge` analogue. Nothing outside the
//! manifest exists implicitly: permitted brokers, the effect-kind
//! ceiling, the allowed host `EffectHandler` bindings, the OS sandbox
//! floor and the UI/API surface bindings are all explicit. The wire
//! form is a flat line document with lowercase-hex free text, the same
//! envelope the driver and standby manifests use.
use std::collections::{BTreeMap, BTreeSet};

use orditela_core::EffectKind;

/// The schema version this parser admits. Unknown versions refuse
/// closed before any capability is read.
pub const MANIFEST_VERSION: u32 = 1;

/// Why a manifest was refused. A refusal is total: a malformed or
/// over-claiming document admits nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestError {
    /// The document is not a `CAPMANIFEST 1` or a line is malformed.
    Syntax,
    /// The schema version is newer than this parser understands.
    Version,
    /// The application name is empty or the ceiling claims no kinds.
    Empty,
    /// The document claims a handler it is not permitted to mount.
    Escalation,
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ManifestError::Syntax => "the manifest is malformed",
            ManifestError::Version => "the manifest schema is newer than this parser",
            ManifestError::Empty => "the manifest admits nothing",
            ManifestError::Escalation => "the manifest claims an unpermitted binding",
        })
    }
}

impl std::error::Error for ManifestError {}

/// The minimum OS confinement a session requires. A floor is a floor:
/// a stricter declared isolation always satisfies it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SandboxFloor {
    /// The OS must scope filesystem access to the domain root.
    pub fs_scoped: bool,
    /// The OS must deny all network access.
    pub net_deny: bool,
    /// The OS must forbid the confined process from spawning children.
    pub no_children: bool,
    /// The OS must scrub the environment to the declared map.
    pub scrub_env: bool,
}

/// A statically checked application capability contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapManifest {
    /// The application name — also the effect domain sessions mint.
    pub name: String,
    /// Broker identities the application may reach.
    pub brokers: BTreeSet<String>,
    /// Effect-kind bitmask: kinds outside the ceiling are denied
    /// before any handler sees them.
    pub ceiling: u64,
    /// Host `EffectHandler` identifiers the application may mount.
    pub handlers: BTreeSet<String>,
    /// The minimum confinement the OS adapter must prove.
    pub floor: SandboxFloor,
    /// UI/API surface bindings the shell exposes to the application.
    pub bindings: BTreeMap<String, String>,
}

impl CapManifest {
    /// Whether `kind` is inside the manifest ceiling.
    pub fn permits(&self, kind: EffectKind) -> bool {
        kind.bit() & self.ceiling != 0
    }

    /// Whether the manifest permits mounting the named host handler.
    pub fn handler_allowed(&self, name: &str) -> bool {
        self.handlers.contains(name)
    }

    /// The serialized manifest as a flat line document.
    pub fn render(&self) -> String {
        let mut out = String::from("CAPMANIFEST 1\n");
        out.push_str(&format!("NAME {}\n", hex_str(&self.name)));
        for broker in &self.brokers {
            out.push_str(&format!("BROKER {}\n", hex_str(broker)));
        }
        out.push_str(&format!("CEILING {}\n", self.ceiling));
        for handler in &self.handlers {
            out.push_str(&format!("HANDLER {}\n", hex_str(handler)));
        }
        out.push_str(&format!(
            "FLOOR {} {} {} {}\n",
            flag(self.floor.fs_scoped),
            flag(self.floor.net_deny),
            flag(self.floor.no_children),
            flag(self.floor.scrub_env),
        ));
        for (key, value) in &self.bindings {
            out.push_str(&format!("BINDING {} {}\n", hex_str(key), hex_str(value)));
        }
        out
    }

    /// Parse and statically check a manifest document.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let mut lines = text.lines();
        match lines.next() {
            Some("CAPMANIFEST 1") => {}
            Some(header) if header.starts_with("CAPMANIFEST ") => {
                return Err(ManifestError::Version);
            }
            _ => return Err(ManifestError::Syntax),
        }
        let mut name = None;
        let mut brokers = BTreeSet::new();
        let mut ceiling = None;
        let mut handlers = BTreeSet::new();
        let mut floor = SandboxFloor::default();
        let mut bindings = BTreeMap::new();
        for line in lines {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts.as_slice() {
                ["NAME", value] => name = Some(unhex(value).ok_or(ManifestError::Syntax)?),
                ["BROKER", value] => {
                    brokers.insert(unhex(value).ok_or(ManifestError::Syntax)?);
                }
                ["CEILING", value] => {
                    ceiling = Some(value.parse::<u64>().map_err(|_| ManifestError::Syntax)?)
                }
                ["HANDLER", value] => {
                    handlers.insert(unhex(value).ok_or(ManifestError::Syntax)?);
                }
                ["FLOOR", fs, net, child, scrub] => {
                    floor = SandboxFloor {
                        fs_scoped: *fs == "1",
                        net_deny: *net == "1",
                        no_children: *child == "1",
                        scrub_env: *scrub == "1",
                    };
                }
                ["BINDING", key, value] => {
                    bindings.insert(
                        unhex(key).ok_or(ManifestError::Syntax)?,
                        unhex(value).ok_or(ManifestError::Syntax)?,
                    );
                }
                _ => return Err(ManifestError::Syntax),
            }
        }
        let manifest = CapManifest {
            name: name.ok_or(ManifestError::Syntax)?,
            brokers,
            ceiling: ceiling.ok_or(ManifestError::Syntax)?,
            handlers,
            floor,
            bindings,
        };
        if manifest.name.is_empty() || manifest.ceiling == 0 {
            return Err(ManifestError::Empty);
        }
        // Bits above the highest declared kind are a claim no ceiling
        // may make — there is no kind they could ever name.
        let known = EffectKind::EmitMetric.bit() * 2 - 1;
        if manifest.ceiling & !known != 0 {
            return Err(ManifestError::Escalation);
        }
        Ok(manifest)
    }
}

fn flag(bit: bool) -> &'static str {
    if bit { "1" } else { "0" }
}

/// Lowercase-hex encode — the protocol's binary-to-wire primitive.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The inverse of [`hex_encode`]; malformed is `None`.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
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

fn hex_str(text: &str) -> String {
    hex_encode(text.as_bytes())
}

fn unhex(text: &str) -> Option<String> {
    String::from_utf8(hex_decode(text)?).ok()
}
