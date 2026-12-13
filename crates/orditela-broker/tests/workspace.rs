//! MVCC workspace: two participants race on immutable CoW snapshots and
//! the broker's CAS commit point decides — the loser conflicts with no
//! dirty write and no lost update, then re-snapshots the live head and
//! commits cleanly.

use std::collections::BTreeMap;
use std::path::Path;

use orditela_broker::Workspace;
use orditela_core::{Cas, Verdict};

/// In-memory CAS store: the authoritative revision chain.
struct MemCas {
    revisions: BTreeMap<(String, i64), String>,
}

impl MemCas {
    fn new() -> Self {
        Self {
            revisions: BTreeMap::new(),
        }
    }

    fn head(&self, artifact: &str) -> i64 {
        self.revisions
            .keys()
            .filter(|(name, _)| name == artifact)
            .map(|(_, rev)| *rev)
            .max()
            .unwrap_or(0)
    }
}

impl Cas for MemCas {
    type Artifact = str;
    type Bytes = String;
    type Error = std::convert::Infallible;

    fn commit(
        &mut self,
        artifact: &str,
        expected: i64,
        body: String,
    ) -> Result<Verdict, Self::Error> {
        let live = self.head(artifact);
        if live != expected {
            return Ok(Verdict::Conflict(live));
        }
        let revision = live + 1;
        self.revisions.insert((artifact.to_owned(), revision), body);
        Ok(Verdict::Committed(revision))
    }

    fn read(&self, artifact: &str, revision: i64) -> Result<Option<String>, Self::Error> {
        Ok(self
            .revisions
            .get(&(artifact.to_owned(), revision))
            .cloned())
    }
}

fn write(dir: &Path, name: &str, body: &str) {
    std::fs::write(dir.join(name), body).unwrap();
}

/// Two concurrent participants each take an immutable snapshot of the
/// same live workspace. The first commit wins; the stale proposal
/// conflicts and leaves every earlier revision byte-identical — the
/// losing participant re-snapshots the live head and commits on top of
/// it, so nothing is lost and nothing is dirty.
#[test]
fn concurrent_snapshots_commit_without_dirty_write_or_lost_update() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    write(&root, "doc", "rev-0\n");
    let mut ws = Workspace::open(&root, MemCas::new()).unwrap();

    // Both participants snapshot under head 0.
    let alice = ws.snapshot("doc").unwrap();
    let blair = ws.snapshot("doc").unwrap();
    assert_eq!(alice.base(), 0);
    assert_eq!(blair.base(), 0);
    // Snapshots are independent clones of the live tree.
    assert_eq!(
        std::fs::read_to_string(alice.dir().join("doc")).unwrap(),
        "rev-0\n"
    );

    // Alice stages and commits first.
    write(alice.dir(), "doc", "rev-0\nalice-1\n");
    assert_eq!(
        ws.publish(alice, "doc", 0, "alice-1".to_owned()).unwrap(),
        Verdict::Committed(1)
    );
    // The committed snapshot was promoted over the live root.
    assert_eq!(
        std::fs::read_to_string(root.join("doc")).unwrap(),
        "rev-0\nalice-1\n"
    );

    // Blair's snapshot is stale: her CAS under expected 0 conflicts and
    // her staged clone is discarded — revision 1 keeps Alice's bytes.
    write(blair.dir(), "doc", "blair-clobber\n");
    assert_eq!(
        ws.publish(blair, "doc", 0, "blair-clobber".to_owned())
            .unwrap(),
        Verdict::Conflict(1)
    );
    assert!(!temp.path().join("workspace.snap-2").exists());
    assert_eq!(ws.read("doc", 1).unwrap().as_deref(), Some("alice-1"));
    assert_eq!(
        std::fs::read_to_string(root.join("doc")).unwrap(),
        "rev-0\nalice-1\n"
    );

    // Blair re-snapshots the live head and lands her update on top.
    let blair = ws.snapshot("doc").unwrap();
    assert_eq!(blair.base(), 1);
    assert_eq!(
        std::fs::read_to_string(blair.dir().join("doc")).unwrap(),
        "rev-0\nalice-1\n"
    );
    write(blair.dir(), "doc", "rev-0\nalice-1\nblair-2\n");
    assert_eq!(
        ws.publish(blair, "doc", 1, "alice-1+blair-2".to_owned())
            .unwrap(),
        Verdict::Committed(2)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("doc")).unwrap(),
        "rev-0\nalice-1\nblair-2\n"
    );

    // Every committed revision remains retrievable and immutable.
    assert_eq!(ws.read("doc", 1).unwrap().as_deref(), Some("alice-1"));
    assert_eq!(
        ws.read("doc", 2).unwrap().as_deref(),
        Some("alice-1+blair-2")
    );
    assert_eq!(ws.head("doc").unwrap(), 2);
}
