//! L3 virtualized storage: an MVCC copy-on-write workspace over a
//! broker-owned [`Cas`] store. A participant clones the live workspace
//! into an immutable snapshot, works there in isolation, and publishes
//! through optimistic concurrency — `CAS(artifact, expected, bytes)`.
//! The broker is the sole commit path, so the live head it tracks is
//! authoritative: a stale proposal conflicts and changes nothing, a
//! committed snapshot is atomically promoted over the live root, and no
//! participant ever observes a torn or dirty write.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use orditela_core::{Cas, Verdict};

/// One MVCC fault: either the filesystem clone/promotion failed or the
/// store refused the commit.
#[derive(Debug)]
pub enum Fault<E> {
    /// A snapshot clone, workspace I/O or atomic promotion failed.
    Io(io::Error),
    /// The backing store refused the operation.
    Store(E),
}

impl<E> From<io::Error> for Fault<E> {
    fn from(error: io::Error) -> Self {
        Fault::Io(error)
    }
}

impl<E: std::fmt::Display> std::fmt::Display for Fault<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Io(error) => write!(f, "workspace I/O failed: {error}"),
            Fault::Store(error) => write!(f, "store refused: {error}"),
        }
    }
}

impl<E: std::error::Error> std::error::Error for Fault<E> {}

/// An immutable copy-on-write clone of the workspace, pinned to the
/// head revision it was taken under. Participants read and stage edits
/// inside [`Snapshot::dir`]; nothing here is ever recycled into another
/// snapshot.
pub struct Snapshot {
    dir: PathBuf,
    base: i64,
}

impl Snapshot {
    /// The private clone of the workspace.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The live head revision this snapshot was taken under — the only
    /// `expected` a publish from this snapshot may legitimately claim.
    pub fn base(&self) -> i64 {
        self.base
    }
}

/// Read the live head revision without writing: a commit with an
/// impossible expectation can only conflict, and the conflict reports
/// the authoritative live revision.
fn live_revision<C, E>(store: &mut C, artifact: &str) -> Result<i64, Fault<E>>
where
    C: Cas<Artifact = str, Bytes = String, Error = E>,
{
    match store
        .commit(artifact, -1, String::new())
        .map_err(Fault::Store)?
    {
        Verdict::Conflict(live) => Ok(live),
        Verdict::Committed(_) => unreachable!("expected -1 cannot equal a live revision"),
    }
}

/// Clone `src` into a fresh `dst`. On APFS a `clonefile` copy is a true
/// copy-on-write clone; anywhere else the fallback is a deep copy —
/// either way the snapshot shares no mutable state with the live tree.
fn clone_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let cloned = Command::new("/bin/cp")
        .arg("-Rc")
        .arg(src)
        .arg(dst)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if cloned {
        return Ok(());
    }
    copy_tree(src, dst)
}

fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::create_dir(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// The live workspace and its broker-owned head store. Snapshots clone
/// `root` copy-on-write; publishes serialize at this boundary so the
/// tracked head revisions are authoritative.
pub struct Workspace<C> {
    root: PathBuf,
    store: C,
    seq: u64,
    heads: BTreeMap<String, i64>,
}

impl<C, E> Workspace<C>
where
    C: Cas<Artifact = str, Bytes = String, Error = E>,
{
    /// A workspace rooted at `root` (created if absent) whose CAS
    /// commits serialize through `store`.
    pub fn open(root: impl Into<PathBuf>, store: C) -> Result<Self, Fault<E>> {
        let root = root.into();
        if !root.exists() {
            std::fs::create_dir_all(&root)?;
        }
        if !root.is_dir() {
            return Err(Fault::Io(io::Error::new(
                io::ErrorKind::NotADirectory,
                "workspace root is not a directory",
            )));
        }
        Ok(Self {
            root,
            store,
            seq: 0,
            heads: BTreeMap::new(),
        })
    }

    /// The authoritative head revision of `artifact` as this broker
    /// last serialized it.
    pub fn head(&mut self, artifact: &str) -> Result<i64, Fault<E>> {
        match self.heads.get(artifact) {
            Some(head) => Ok(*head),
            None => {
                let live = live_revision(&mut self.store, artifact)?;
                self.heads.insert(artifact.to_owned(), live);
                Ok(live)
            }
        }
    }

    /// Clone the live workspace into an immutable CoW snapshot pinned
    /// to `artifact`'s current head. The clone is a sibling of the live
    /// root and exclusively owned by its participant.
    pub fn snapshot(&mut self, artifact: &str) -> Result<Snapshot, Fault<E>> {
        let base = self.head(artifact)?;
        self.seq += 1;
        let dir = self
            .root
            .with_file_name(format!("{}.snap-{}", self.name(), self.seq));
        clone_tree(&self.root, &dir)?;
        Ok(Snapshot { dir, base })
    }

    /// Publish `body` as the next revision of `artifact` iff `expected`
    /// equals the live head. A committed snapshot is atomically promoted
    /// over the live root; a conflicting one is discarded with the prior
    /// revision intact — never a dirty write, never a lost update.
    pub fn publish(
        &mut self,
        snapshot: Snapshot,
        artifact: &str,
        expected: i64,
        body: String,
    ) -> Result<Verdict, Fault<E>> {
        match self
            .store
            .commit(artifact, expected, body)
            .map_err(Fault::Store)?
        {
            Verdict::Committed(revision) => {
                self.heads.insert(artifact.to_owned(), revision);
                self.promote(snapshot)?;
                Ok(Verdict::Committed(revision))
            }
            Verdict::Conflict(live) => {
                self.heads.insert(artifact.to_owned(), live);
                let _ = std::fs::remove_dir_all(&snapshot.dir);
                Ok(Verdict::Conflict(live))
            }
        }
    }

    /// Read the exact committed bytes of a revision through the store.
    pub fn read(&self, artifact: &str, revision: i64) -> Result<Option<String>, Fault<E>> {
        self.store.read(artifact, revision).map_err(Fault::Store)
    }

    /// Atomically promote a committed snapshot over the live root: the
    /// old root moves aside, the snapshot takes its place, and the old
    /// tree is removed — readers never see a half-written workspace.
    fn promote(&mut self, snapshot: Snapshot) -> io::Result<()> {
        let scratch = self
            .root
            .with_file_name(format!("{}.promoted-{}", self.name(), self.seq));
        std::fs::rename(&self.root, &scratch)?;
        if let Err(error) = std::fs::rename(&snapshot.dir, &self.root) {
            let _ = std::fs::rename(&scratch, &self.root);
            return Err(error);
        }
        let _ = std::fs::remove_dir_all(&scratch);
        Ok(())
    }

    fn name(&self) -> String {
        self.root
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ws".to_owned())
    }
}
