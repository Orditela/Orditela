//! The sole write boundary for Agent proposals. A receipt binds the inode
//! installed by this host, not just matching text found during recovery.
use super::{Result, check, valid_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn digest_valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[derive(Default)]
pub(crate) struct Deliveries<'a>(BTreeMap<&'a str, (&'a str, &'a str)>);

impl<'a> Deliveries<'a> {
    pub(super) fn record(
        &mut self,
        id: &'a str,
        base: Option<&str>,
        file: &'a Value,
    ) -> Result<()> {
        let path = super::field(file, "path")?;
        let hash = super::field(file, "sha256")?;
        check(
            valid_path(path) && digest_valid(hash) && base.is_none_or(digest_valid),
            "invalid_delivery",
        )?;
        if let Some((_, prior)) = self.0.get(path) {
            check(base == Some(*prior), "delivery_chain_broken")?;
        }
        self.0.insert(path, (id, hash));
        Ok(())
    }

    pub(crate) fn latest(&self, path: &str) -> Option<(&str, &str)> {
        self.0.get(path).copied()
    }

    pub(crate) fn verify(&self, path: &str, current: Option<&str>) -> Result<()> {
        if let Some((_, expected)) = self.latest(path) {
            check(current == Some(expected), "delivery_changed")?;
        }
        Ok(())
    }
}

/// Publication order is not the order of assignment or the order of
/// dependencies. Only an installed successor with the exact previous base
/// can supersede a delivered digest.
pub(crate) fn deliveries(work: &Value) -> Result<Deliveries<'_>> {
    let mut published = BTreeMap::new();
    for a in work["actions"].as_array().ok_or("invalid_work")? {
        if a["generation"] != work["generation"] || a["receipt"]["artifact"].is_null() {
            continue;
        }
        let id = super::field(a, "id")?;
        check(
            a["state"] == "completed" && published.insert(id, a).is_none(),
            "invalid_delivery",
        )?;
    }
    let mut versions = Deliveries::default();
    let mut revision = 0;
    for event in work["history"].as_array().ok_or("invalid_work")? {
        if event["kind"] != "published" {
            continue;
        }
        let id = super::field(event, "id")?;
        let Some(a) = published.remove(id) else {
            continue;
        };
        let next = event["revision"].as_u64().ok_or("missing_revision")?;
        check(
            next > revision && event["actionEpoch"] == a["epoch"],
            "delivery_order",
        )?;
        revision = next;
        let file = &a["receipt"]["artifact"];
        let proposal = &a["proposal"];
        let path = super::field(file, "path")?;
        super::in_scope(work, a, path)?;
        let base = proposal.get("baseSha256").ok_or("missing_delivery_base")?;
        check(
            proposal["path"] == path
                && proposal["sha256"] == file["sha256"]
                && (base.is_null() || base.is_string())
                && a["receipt"]["evidence"].as_array().is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|e| e["path"] == path && e.get("sha256") == Some(base))
                }),
            "delivery_identity",
        )?;
        versions.record(id, base.as_str(), file)?;
    }
    check(published.is_empty(), "missing_publication")?;
    Ok(versions)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    pub path: String,
    pub base_sha256: Option<String>,
    pub content: String,
    pub sha256: String,
    pub stamp: Option<Stamp>,
    pub staging: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stamp {
    device: u64,
    inode: u64,
}

impl Proposal {
    pub fn parse(value: Value, scope: &[String]) -> Result<Self> {
        let path = super::field(&value, "path")?.to_owned();
        check(valid_path(&path) && scope.contains(&path), "outside_scope")?;
        check(
            value
                .as_object()
                .is_some_and(|obj| obj.len() == 3 && obj.contains_key("baseSha256")),
            "invalid_proposal",
        )?;
        let base_sha256 = match &value["baseSha256"] {
            Value::Null => None,
            Value::String(s) if digest_valid(s) => Some(s.clone()),
            _ => return Err("invalid_base_digest".into()),
        };
        let content = value["content"]
            .as_str()
            .ok_or("invalid_content")?
            .to_owned();
        let sha256 = sha256(content.as_bytes());
        check(
            !content.contains('\0') && base_sha256.as_ref() != Some(&sha256),
            "invalid_or_unchanged",
        )?;
        Ok(Self {
            path,
            base_sha256,
            content,
            sha256,
            stamp: None,
            staging: None,
        })
    }
    pub fn receipt(&self) -> Value {
        json!({"path":self.path,"sha256":self.sha256})
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod files {
    use super::*;
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, RenameFlags, openat, renameat_with, unlinkat};
    use std::fs::{File, Metadata};
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW);
    fn parent(root: &Path, path: &str) -> Result<(File, String)> {
        check(valid_path(path), "invalid_path")?;
        let mut dir =
            File::from(openat(CWD, root, DIR, Mode::empty()).map_err(|_| "invalid_root")?);
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                return Ok((dir, part.into()));
            }
            dir = File::from(openat(&dir, part, DIR, Mode::empty()).map_err(|_| "invalid_parent")?);
        }
        Err("invalid_path".into())
    }
    fn stamp(meta: &Metadata) -> Stamp {
        Stamp {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
    fn regular(dir: &File, name: &str) -> Result<Option<(File, Metadata)>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = match openat(dir, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err("unreadable_artifact".into()),
        };
        let meta = file.metadata().map_err(|_| "unreadable_artifact")?;
        check(meta.is_file() && meta.nlink() == 1, "invalid_artifact")?;
        Ok(Some((file, meta)))
    }

    pub fn source(root: &Path, path: &str) -> Result<Option<String>> {
        let (dir, name) = parent(root, path)?;
        let Some((mut file, _)) = regular(&dir, &name)? else {
            return Ok(None);
        };
        let mut content = String::new();
        file.read_to_string(&mut content)
            .map_err(|_| "source_not_utf8")?;
        Ok(Some(content))
    }

    /// A package may include its root .gitignore. This exception is not
    /// available to Agent workspace reads or any write operation.
    pub fn package_bytes(root: &Path, path: &str) -> Result<Vec<u8>> {
        let (dir, name) = if path == ".gitignore" {
            (
                File::from(openat(CWD, root, DIR, Mode::empty()).map_err(|_| "invalid_root")?),
                path.to_owned(),
            )
        } else {
            parent(root, path)?
        };
        let (mut file, _) = regular(&dir, &name)?.ok_or("missing_source")?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| "unreadable_source")?;
        Ok(bytes)
    }

    fn inspect(dir: &File, name: &str) -> Result<Option<(Stamp, String, u32)>> {
        let Some((mut file, meta)) = regular(dir, name)? else {
            return Ok(None);
        };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = file.read(&mut buf).map_err(|_| "unreadable_artifact")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(Some((
            stamp(&meta),
            format!("{:x}", hasher.finalize()),
            meta.mode() & 0o777,
        )))
    }

    pub fn verify(root: &Path, path: &str, digest: &str) -> Result<()> {
        verify_source(root, path, Some(digest))
    }

    pub fn verify_source(root: &Path, path: &str, digest: Option<&str>) -> Result<()> {
        let (dir, name) = parent(root, path)?;
        check(
            inspect(&dir, &name)?.as_ref().map(|v| v.1.as_str()) == digest,
            "evidence_changed",
        )
    }

    pub struct Stage {
        dir: File,
        name: String,
        temp: String,
        original: Option<(Stamp, String, u32)>,
        clean: bool,
        pub stamp: Stamp,
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            if self.clean {
                let _ = unlinkat(&self.dir, self.temp.as_str(), AtFlags::empty());
            }
        }
    }

    pub fn stage(root: &Path, p: &Proposal) -> Result<Stage> {
        check(sha256(p.content.as_bytes()) == p.sha256, "proposal_corrupt")?;
        let (dir, name) = parent(root, &p.path)?;
        let original = inspect(&dir, &name)?;
        check(
            original.as_ref().map(|v| &v.1) == p.base_sha256.as_ref(),
            "base_changed",
        )?;
        let temp = format!(".orditela-{}-{}", std::process::id(), p.sha256);
        let mut file = File::from(
            openat(
                &dir,
                temp.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| "stage_unavailable")?,
        );
        let stamp = stamp(&file.metadata().map_err(|_| "stage_unavailable")?);
        let stage = Stage {
            dir,
            name,
            temp,
            original,
            clean: true,
            stamp,
        };
        file.write_all(p.content.as_bytes())
            .map_err(|_| "stage_failed")?;
        if let Some((_, _, mode)) = &stage.original {
            file.set_permissions(std::fs::Permissions::from_mode(*mode))
                .map_err(|_| "mode_failed")?;
        }
        file.sync_all().map_err(|_| "stage_failed")?;
        Ok(stage)
    }

    impl Stage {
        pub fn temporary(&self) -> &str {
            &self.temp
        }
        pub fn install(
            mut self,
            p: &Proposal,
            authority: Option<&crate::coordination::Authority>,
        ) -> Result<()> {
            let temporary = self.temp.as_str();
            let name = self.name.as_str();
            check(
                inspect(&self.dir, temporary)?
                    .is_some_and(|(id, hash, _)| id == self.stamp && hash == p.sha256)
                    && inspect(&self.dir, name)? == self.original,
                "base_changed",
            )?;
            let flags = if self.original.is_some() {
                RenameFlags::EXCHANGE
            } else {
                RenameFlags::NOREPLACE
            };
            // Complete all potentially slow hashing before the last veto.
            // SQLite and the filesystem do not share an atomic commit.
            if let Some(permit) = authority {
                permit.install(p).map_err(|e| {
                    if e == "lease_expired" {
                        "lease_expired"
                    } else {
                        "publication_denied"
                    }
                })?;
            }
            renameat_with(&self.dir, temporary, &self.dir, name, flags)
                .map_err(|_| "install_failed")?;
            self.clean = false;
            if self.original.is_some() {
                // Do not discard the displaced file if another writer raced
                // the identity check. Retain both versions for reconciliation.
                check(
                    inspect(&self.dir, temporary)? == self.original,
                    "displaced_file_changed",
                )?;
                unlinkat(&self.dir, temporary, AtFlags::empty())
                    .map_err(|_| "cleanup_unconfirmed")?;
            }
            self.dir.sync_all().map_err(|_| "sync_unconfirmed")?;
            Ok(())
        }
    }

    pub fn installed(root: &Path, p: &Proposal) -> Result<bool> {
        let (dir, name) = parent(root, &p.path)?;
        if let Some(temp) = &p.staging {
            check(
                !temp.contains('/')
                    && temp.starts_with(".orditela-")
                    && inspect(&dir, temp)?.is_none(),
                "cleanup_unconfirmed",
            )?;
        }
        dir.sync_all().map_err(|_| "sync_unconfirmed")?;
        Ok(inspect(&dir, &name)?
            .is_some_and(|(id, hash, _)| Some(id) == p.stamp && hash == p.sha256))
    }
}
