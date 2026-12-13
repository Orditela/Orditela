//! The specialization manifest: the immutable, scalar-only descriptor a
//! sterile standby worker consumes exactly once. Free-text fields travel
//! lowercase-hex so the manifest is a flat line document — no structure
//! richer than the driver's wire contract crosses the pipe.
use std::collections::BTreeMap;
use std::process::Command;

use crate::{Domain, Isolation, ResourceLimits};

/// The parsed manifest: the declared isolation, the domain custody and
/// the target command — everything needed to cross the one-way
/// specialization barrier.
pub struct Manifest {
    pub spec: Isolation,
    pub writable_root: Option<String>,
    pub env: BTreeMap<String, String>,
    pub program: String,
    pub args: Vec<String>,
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
    if text == "-" {
        return Some(String::new());
    }
    String::from_utf8(hex_decode(text)?).ok()
}

fn flag(bit: bool) -> &'static str {
    if bit { "1" } else { "0" }
}

fn number(value: Option<u64>) -> String {
    value.map_or_else(|| "max".to_owned(), |value| value.to_string())
}

fn parse_number(text: &str) -> Option<Option<u64>> {
    if text == "max" {
        Some(None)
    } else {
        text.parse::<u64>().ok().map(Some)
    }
}

/// Encode the specialization manifest for `(spec, domain, command)`.
/// The domain's environment is emitted verbatim — custody of what may
/// cross was adjudicated when the domain was claimed.
pub fn encode(spec: Isolation, domain: &Domain, command: &Command) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "SPEC {} {} {} {}\n",
        flag(spec.fs_scoped),
        flag(spec.net_deny),
        flag(spec.no_children),
        flag(spec.scrub_env),
    ));
    out.push_str(&format!(
        "LIMITS {} {} {} {} {}\n",
        number(spec.resources.memory_low_bytes),
        number(spec.resources.memory_soft_cap_bytes),
        number(spec.resources.memory_hard_cap_bytes),
        number(spec.resources.swap_max_bytes),
        number(spec.resources.max_pids),
    ));
    let root = domain
        .writable_root()
        .map(|root| hex_str(&root.to_string_lossy()))
        .unwrap_or_else(|| "-".to_owned());
    out.push_str(&format!("ROOT {root}\n"));
    for (key, value) in domain.env() {
        out.push_str(&format!("ENV {} {}\n", hex_str(key), hex_str(value)));
    }
    out.push_str(&format!(
        "EXEC {}\n",
        hex_str(&command.get_program().to_string_lossy())
    ));
    for arg in command.get_args() {
        out.push_str(&format!("ARG {}\n", hex_str(&arg.to_string_lossy())));
    }
    out
}

/// Parse the manifest lines; anything malformed is `None` — the sterile
/// worker exits rather than specializing a corrupt descriptor.
pub fn decode(text: &str) -> Option<Manifest> {
    let mut spec = None;
    let mut resources = None;
    let mut writable_root = None;
    let mut env = BTreeMap::new();
    let mut program = None;
    let mut args = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        match parts.as_slice() {
            ["SPEC", fs, net, child, scrub] => {
                spec = Some(Isolation {
                    fs_scoped: *fs == "1",
                    net_deny: *net == "1",
                    no_children: *child == "1",
                    scrub_env: *scrub == "1",
                    resources: ResourceLimits::NONE,
                });
            }
            ["LIMITS", low, soft, hard, swap, pids] => {
                resources = Some(ResourceLimits {
                    memory_low_bytes: parse_number(low)?,
                    memory_soft_cap_bytes: parse_number(soft)?,
                    memory_hard_cap_bytes: parse_number(hard)?,
                    swap_max_bytes: parse_number(swap)?,
                    max_pids: parse_number(pids)?,
                });
            }
            ["ROOT", root] => {
                writable_root = if *root == "-" {
                    None
                } else {
                    Some(unhex(root)?)
                };
            }
            ["ENV", key, value] => {
                env.insert(unhex(key)?, unhex(value)?);
            }
            ["EXEC", path] => {
                program = Some(unhex(path)?);
            }
            ["ARG", arg] => {
                args.push(unhex(arg)?);
            }
            _ => return None,
        }
    }
    let resources = resources?;
    if resources.validate().is_err() {
        return None;
    }
    if let Some(spec) = spec.as_mut() {
        spec.resources = resources;
    }
    Some(Manifest {
        spec: spec?,
        writable_root,
        env,
        program: program?,
        args,
    })
}
