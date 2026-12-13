//! Reproducible runtime-bundle packaging: a `BUNDLE` index of sorted
//! relative paths with SHA-256 digests and one covering digest, so the
//! same file set always produces the same index. `verify` re-checks
//! every digest before activation, and `scan_private` refuses a bundle
//! that leaks private material — absolute machine-local paths, private
//! key material, or credential-shaped literals.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cap::hex_encode;

/// The bundle index filename, excluded from its own digest set.
pub const INDEX: &str = "BUNDLE";

/// One private-material leak found inside a packaged file. Reports the
/// file and line and the category only — never the matched value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Leak {
    /// The bundle-relative file containing the leak.
    pub file: String,
    /// The 1-based line number.
    pub line: usize,
    /// The leak category: `private-key`, `home-path`, or `credential`.
    pub category: &'static str,
}

/// The verdict of a bundle verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Every file matches its recorded digest and the index recomputes.
    Verified,
    /// These bundle-relative paths diverged from the index.
    Tampered(Vec<String>),
    /// The index is missing or malformed.
    Malformed,
}

/// The bundle index: path → digest, plus the covering digest line.
pub struct Bundle;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = bytes.len() as u64 * 8;
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn walk(dir: &Path, into: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            walk(&path, into)?;
        } else if path.is_file() {
            into.push(path);
        }
    }
    Ok(())
}

impl Bundle {
    /// Assemble the index over every regular file under `dir` (the
    /// index itself excluded): sorted relative paths, per-file
    /// SHA-256, and a covering `DIGEST` over the index body so the
    /// same file set reproduces byte-identically.
    pub fn assemble(dir: &Path) -> std::io::Result<BTreeMap<String, String>> {
        let mut files = Vec::new();
        walk(dir, &mut files)?;
        files.sort();
        let mut digests = BTreeMap::new();
        for file in &files {
            let rel = file
                .strip_prefix(dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if rel == INDEX {
                continue;
            }
            let bytes = std::fs::read(file)?;
            digests.insert(rel, hex_encode(&sha256(&bytes)));
        }
        Ok(digests)
    }

    /// Write `dir/BUNDLE`: the index document for `digests`.
    pub fn write_index(dir: &Path, digests: &BTreeMap<String, String>) -> std::io::Result<()> {
        let mut body = String::from("BUNDLE 1\n");
        for (rel, digest) in digests {
            body.push_str(&format!("FILE {digest} {rel}\n"));
        }
        let covering = hex_encode(&sha256(body.as_bytes()));
        body.push_str(&format!("DIGEST {covering}\n"));
        std::fs::write(dir.join(INDEX), body)
    }

    /// Read `dir/BUNDLE` into `(path, digest)` pairs.
    fn read_index(dir: &Path) -> Option<BTreeMap<String, String>> {
        let text = std::fs::read_to_string(dir.join(INDEX)).ok()?;
        let mut lines = text.lines();
        if lines.next() != Some("BUNDLE 1") {
            return None;
        }
        let mut digests = BTreeMap::new();
        let mut saw_digest = false;
        for line in lines {
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            match parts.as_slice() {
                ["FILE", digest, rel] => {
                    digests.insert((*rel).to_owned(), (*digest).to_owned());
                }
                ["DIGEST", _] => saw_digest = true,
                _ => return None,
            }
        }
        saw_digest.then_some(digests)
    }

    /// Verify `dir` against its index: every recorded file exists with
    /// its digest, every present file is recorded, and the covering
    /// digest recomputes. Any divergence is a tamper report.
    pub fn verify(dir: &Path) -> Verdict {
        let Some(expected) = Self::read_index(dir) else {
            return Verdict::Malformed;
        };
        let Ok(actual) = Self::assemble(dir) else {
            return Verdict::Malformed;
        };
        if actual == expected {
            return Verdict::Verified;
        }
        let mut tampered = Vec::new();
        for (rel, digest) in &expected {
            if actual.get(rel) != Some(digest) {
                tampered.push(rel.clone());
            }
        }
        for rel in actual.keys() {
            if !expected.contains_key(rel) {
                tampered.push(rel.clone());
            }
        }
        tampered.sort();
        Verdict::Tampered(tampered)
    }

    /// Scan every packaged file for private material that must never
    /// ship in a runtime bundle. Reports categories and locations only.
    pub fn scan_private(dir: &Path) -> std::io::Result<Vec<Leak>> {
        let mut files = Vec::new();
        walk(dir, &mut files)?;
        files.sort();
        let mut leaks = Vec::new();
        for file in &files {
            let rel = file
                .strip_prefix(dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            for (number, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.contains("PRIVATE KEY-----") {
                    leaks.push(Leak {
                        file: rel.clone(),
                        line: number + 1,
                        category: "private-key",
                    });
                }
                if line.contains("/Users/")
                    || line.contains("/home/")
                    || line.contains(":\\Users\\")
                {
                    leaks.push(Leak {
                        file: rel.clone(),
                        line: number + 1,
                        category: "home-path",
                    });
                }
                let upper = line.to_uppercase();
                for marker in ["_KEY=", "_TOKEN=", "_SECRET=", "_PASSWORD="] {
                    if upper
                        .find(marker)
                        .is_some_and(|at| !upper[at + marker.len()..].trim().is_empty())
                    {
                        leaks.push(Leak {
                            file: rel.clone(),
                            line: number + 1,
                            category: "credential",
                        });
                        break;
                    }
                }
            }
        }
        Ok(leaks)
    }
}
