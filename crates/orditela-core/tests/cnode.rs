//! Broker CNode capability table: monotonic attenuation, O(1)
//! generational revocation at the grant root, mid-tree tombstone
//! revocation, and queued-write revalidation at the commit point.

use orditela_core::{Authority, CNode, CNodeError, CapPermit, Fence, Rights};

const REVIEW: Rights = Rights(0b01);
const PUBLISH: Rights = Rights(0b10);

fn fence() -> Fence {
    Fence {
        domain_epoch: 1,
        owner_epoch: 7,
        attempt: 7,
    }
}

/// Revoking a grant root bumps one generation and atomically retires the
/// root with every handle derived under it — a single O(1) serialized
/// step, no per-descendant walk.
#[test]
fn grant_revocation_retires_the_whole_tree_o1() {
    let mut table: CNode<u64> = CNode::new();
    let root = table.mint(REVIEW | PUBLISH);
    let child = Authority::derive(&mut table, &root, PUBLISH).unwrap();
    let leaf = Authority::derive(&mut table, &child, PUBLISH).unwrap();
    let sibling = Authority::derive(&mut table, &root, REVIEW).unwrap();
    let permits: Vec<CapPermit<u64>> = [&root, &child, &leaf, &sibling]
        .into_iter()
        .map(|cap| Authority::issue(&mut table, cap, &1, fence()).unwrap())
        .collect();

    Authority::revoke(&mut table, &root).unwrap();

    for cap in [root, child, leaf, sibling] {
        assert!(!table.live(&cap));
        assert_eq!(
            Authority::issue(&mut table, &cap, &1, fence()).unwrap_err(),
            CNodeError::Stale
        );
        assert_eq!(
            Authority::derive(&mut table, &cap, REVIEW),
            Err(CNodeError::Stale)
        );
    }
    // Every permit minted before the revoke is stale at the commit point.
    for permit in &permits {
        assert!(!table.revalidate(permit));
    }
    // A fresh grant is unaffected and keeps minting.
    let next = table.mint(Rights::ALL);
    assert!(table.live(&next));
    assert!(Authority::issue(&mut table, &next, &1, fence()).is_ok());
}

/// Tombstoning a mid-tree handle kills exactly its subtree: the grant
/// root and siblings stay live while the revoked handle and its
/// descendants are refused.
#[test]
fn midtree_revocation_kills_only_the_subtree() {
    let mut table: CNode<u64> = CNode::new();
    let root = table.mint(REVIEW | PUBLISH);
    let branch = Authority::derive(&mut table, &root, REVIEW | PUBLISH).unwrap();
    let leaf = Authority::derive(&mut table, &branch, PUBLISH).unwrap();
    let twin = Authority::derive(&mut table, &root, REVIEW).unwrap();
    let twin_leaf = Authority::derive(&mut table, &twin, REVIEW).unwrap();

    Authority::revoke(&mut table, &branch).unwrap();

    for cap in [root, twin, twin_leaf] {
        assert!(table.live(&cap));
    }
    for cap in [branch, leaf] {
        assert!(!table.live(&cap));
        assert_eq!(
            Authority::issue(&mut table, &cap, &1, fence()).unwrap_err(),
            CNodeError::Stale
        );
    }
    // A handle derived under the tombstone after the revoke is refused.
    assert_eq!(
        Authority::derive(&mut table, &branch, REVIEW),
        Err(CNodeError::Stale)
    );
    // The live branch still derives and issues.
    let fresh = Authority::derive(&mut table, &twin, REVIEW).unwrap();
    assert!(Authority::issue(&mut table, &fresh, &2, fence()).is_ok());
}

/// Attenuation narrows only: a mask carrying a bit the parent lacks is
/// refused, and revocation of one grant does not touch another.
#[test]
fn derive_only_narrows_and_grants_are_independent() {
    let mut table: CNode<u64> = CNode::new();
    let parent = table.mint(REVIEW);
    assert_eq!(
        Authority::derive(&mut table, &parent, REVIEW | PUBLISH),
        Err(CNodeError::Widening)
    );

    let other = table.mint(Rights::ALL);
    Authority::revoke(&mut table, &parent).unwrap();
    assert!(table.live(&other));
    let child = Authority::derive(&mut table, &other, PUBLISH).unwrap();
    assert!(table.live(&child));
}

/// A write queued under a minted permit is refused at the commit point
/// once any ancestor of its handle was revoked — the loser of the race
/// never reaches the executor.
#[test]
fn queued_write_revoked_before_commit_is_refused() {
    let mut table: CNode<u64> = CNode::new();
    let root = table.mint(REVIEW | PUBLISH);
    let writer = Authority::derive(&mut table, &root, PUBLISH).unwrap();
    let permit = Authority::issue(&mut table, &writer, &42, fence()).unwrap();
    assert!(table.revalidate(&permit));

    // The write sits queued while the parent handle is revoked.
    Authority::revoke(&mut table, &writer).unwrap();
    assert!(!table.revalidate(&permit));
    assert_eq!(permit.run(), &42);

    // A second commit point, this time revoking the whole grant.
    let root = table.mint(REVIEW | PUBLISH);
    let permit = Authority::issue(&mut table, &root, &43, fence()).unwrap();
    Authority::revoke(&mut table, &root).unwrap();
    assert!(!table.revalidate(&permit));
}
