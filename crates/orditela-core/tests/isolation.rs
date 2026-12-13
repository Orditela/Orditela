//! Cross-domain isolation: resource-owner commit adjudication, bounded
//! dual-plane backpressure, and supervision-owned cancellation. The
//! external side-effect oracle is a counted executor — a refused write
//! must never reach it.

use std::cell::Cell;

use orditela_core::{
    Adjudicated, CancelBy, CommitGate, EffectId, Enqueue, Executor, Fence, FrameTree, Invocation,
    Planes, Poll, Receipt, Rights, StopState, Supervision, TreeError,
};

fn fence() -> Fence {
    Fence {
        domain_epoch: 1,
        owner_epoch: 1,
        attempt: 1,
    }
}

fn invocation(ordinal: i64) -> Invocation<String> {
    Invocation {
        id: EffectId {
            domain: "dom".to_owned(),
            run: 1,
            attempt: 1,
            ordinal,
        },
        payload: format!("payload-{ordinal}"),
    }
}

/// The resource owner: `execute` is the external write oracle.
struct Counting(Cell<usize>);

impl Executor<String, String> for Counting {
    fn execute(&mut self, operation: &Invocation<String>) -> Option<Receipt<String>> {
        self.0.set(self.0.get() + 1);
        Some(Receipt {
            id: operation.id.clone(),
            outcome: "committed".to_owned(),
        })
    }

    fn lookup(&mut self, _: &EffectId) -> Option<Receipt<String>> {
        None
    }
}

/// An executor whose commit happened but whose reply was lost — the
/// admitted write stays in doubt.
struct LostReply(Cell<usize>);

impl Executor<String, String> for LostReply {
    fn execute(&mut self, _: &Invocation<String>) -> Option<Receipt<String>> {
        self.0.set(self.0.get() + 1);
        None
    }

    fn lookup(&mut self, _: &EffectId) -> Option<Receipt<String>> {
        None
    }
}

/// The falsifying case: an approved, queued write that is revoked before
/// it reaches the commit point must be refused, and the external write
/// count must stay zero.
#[test]
fn approved_queued_write_revoked_before_commit_is_denied() {
    let minted = fence();
    let mut gate = CommitGate::new(fence(), Counting(Cell::new(0)));

    gate.queue(invocation(1), minted);
    gate.queue(invocation(2), minted);
    assert_eq!(gate.queued(), 2);

    // Revocation lands while both writes still wait at the resource
    // owner: the live fence moves past their minted tokens.
    gate.revoke();
    let verdicts = gate.drain::<String>();
    assert_eq!(
        verdicts,
        vec![
            Adjudicated::Denied(invocation(1).id),
            Adjudicated::Denied(invocation(2).id),
        ]
    );
    assert_eq!(gate.inner().0.get(), 0, "no external write may start");
    assert_eq!(gate.queued(), 0);
}

/// A live queued write commits exactly once; an admitted write whose
/// reply is lost is in doubt, never denied and never repeated.
#[test]
fn live_write_commits_once_and_lost_reply_stays_in_doubt() {
    let minted = fence();
    let mut gate = CommitGate::new(fence(), Counting(Cell::new(0)));
    gate.queue(invocation(1), minted);
    assert_eq!(
        gate.commit_one::<String>(),
        Some(Adjudicated::Committed(Receipt {
            id: invocation(1).id,
            outcome: "committed".to_owned(),
        }))
    );
    assert_eq!(gate.inner().0.get(), 1);

    let mut lost = CommitGate::new(fence(), LostReply(Cell::new(0)));
    lost.queue(invocation(2), minted);
    assert_eq!(
        lost.commit_one::<String>(),
        Some(Adjudicated::InDoubt(invocation(2).id))
    );
    assert_eq!(lost.inner().0.get(), 1, "the commit happened once");

    // A superseded owner also refuses queued tokens from the old fence.
    let mut stale = CommitGate::new(fence(), Counting(Cell::new(0)));
    stale.queue(invocation(3), minted);
    stale.supersede(Fence {
        domain_epoch: 1,
        owner_epoch: 9,
        attempt: 9,
    });
    assert_eq!(
        stale.commit_one::<String>(),
        Some(Adjudicated::Denied(invocation(3).id))
    );
    assert_eq!(stale.inner().0.get(), 0);
}

/// The falsifying load case: a reader that never drains domain `a`'s
/// bounded plane forces only a bounded gap — domain `b`'s scheduling and
/// both domains' cancel path are never touched.
#[test]
fn slow_reader_and_fault_quarantine_to_their_domain() {
    let mut planes: Planes<&'static str, i32, &'static str> = Planes::new(8);

    // Domain `a` floods its plane; the reader never polls.
    let mut dropped = 0usize;
    for item in 0..64 {
        if let Enqueue::Gapped(n) = planes.produce("a", item) {
            dropped += n;
        }
    }
    assert_eq!(dropped, 56, "only the bound survives pressure");

    // Domain `b` schedules and drains normally under `a`'s flood.
    for item in 0..3 {
        assert_eq!(planes.produce("b", item), Enqueue::Queued);
    }
    for item in 0..3 {
        assert_eq!(planes.poll(&"b"), Poll::Item(item));
    }

    // Cancel on the control path is immediate for both domains.
    planes.send("b", "cancel");
    planes.send("a", "cancel");
    assert_eq!(planes.next_control(), Some(("b", "cancel")));
    assert_eq!(planes.next_control(), Some(("a", "cancel")));

    // The slow reader gets a bounded gap notice, then the freshest items.
    assert_eq!(planes.poll(&"a"), Poll::Gap(56));
    for item in 56..64 {
        assert_eq!(planes.poll(&"a"), Poll::Item(item));
    }

    // A crashed driver quarantines `a` alone: its data plane is dead,
    // its cancel path still flows, `b` never notices.
    planes.fault(&"a");
    assert_eq!(planes.produce("a", 99), Enqueue::Quarantined);
    assert_eq!(planes.poll(&"a"), Poll::Quarantined);
    planes.send("a", "revoke");
    assert_eq!(planes.next_control(), Some(("a", "revoke")));
    assert_eq!(planes.produce("b", 9), Enqueue::Queued);
    assert_eq!(planes.poll(&"b"), Poll::Item(9));
}

/// A frame that merely depends on an independently owned producer holds
/// no cancel right over it; only the host or a supervision ancestor does.
#[test]
fn dependency_confers_no_cancel_right() {
    let mut tree = FrameTree::with_capacity(8);
    let root = tree
        .spawn_root(Supervision::OneForOne, Rights::ALL)
        .unwrap();
    let producer = tree
        .spawn(root, Supervision::Temporary, Rights::ALL)
        .unwrap();
    let consumer = tree
        .spawn(root, Supervision::Temporary, Rights::ALL)
        .unwrap();
    tree.depend(consumer, producer).unwrap();

    // The downstream consumer depends on the producer but cannot cancel it.
    assert_eq!(
        tree.cancel(CancelBy::Frame(consumer), producer, |_| {
            StopState::<()>::Confirmed
        })
        .unwrap_err(),
        TreeError::Foreign
    );

    // The producer's own supervision owner — and the host — may cancel.
    let report = tree
        .cancel(CancelBy::Frame(root), producer, |_| {
            StopState::<()>::Confirmed
        })
        .unwrap();
    assert!(report.stopped());
    assert!(report.frames().contains_key(&producer));
}

/// A parent cancel reports each supervised child with its own durable
/// stop state: while any child is unconfirmed or in doubt the subtree is
/// never reported stopped.
#[test]
fn parent_cancel_reports_each_child_until_confirmed() {
    let mut tree = FrameTree::with_capacity(8);
    let root = tree
        .spawn_root(Supervision::OneForOne, Rights::ALL)
        .unwrap();
    let parent = tree
        .spawn(root, Supervision::RestForOne, Rights::ALL)
        .unwrap();
    let confirmed = tree
        .spawn(parent, Supervision::Temporary, Rights::ALL)
        .unwrap();
    let in_doubt = tree
        .spawn(parent, Supervision::Temporary, Rights::ALL)
        .unwrap();
    let grandchild = tree
        .spawn(in_doubt, Supervision::Temporary, Rights::ALL)
        .unwrap();

    let proof = |frame| {
        if frame == confirmed {
            StopState::Confirmed
        } else if frame == in_doubt {
            StopState::InDoubt("effect-7")
        } else {
            StopState::Requested
        }
    };
    let report = tree.cancel(CancelBy::Host, parent, proof).unwrap();

    // The whole subtree is reported — never a bare "stopped".
    assert!(!report.stopped());
    assert_eq!(report.frames()[&in_doubt], StopState::InDoubt("effect-7"));
    let unconfirmed: std::collections::BTreeSet<_> = report.unconfirmed().collect();
    assert_eq!(
        unconfirmed,
        [parent, in_doubt, grandchild].into_iter().collect()
    );

    // A cancelled subtree admits no new work.
    assert_eq!(
        tree.spawn(confirmed, Supervision::Temporary, Rights::ALL)
            .unwrap_err(),
        TreeError::Cancelled
    );
    // And a suspended member cannot resume under cancellation.
    let suspended = tree
        .spawn(root, Supervision::Temporary, Rights::ALL)
        .unwrap();
    tree.suspend(suspended).unwrap();
    tree.cancel(CancelBy::Host, root, |_| StopState::<()>::Confirmed)
        .unwrap();
    assert_eq!(tree.wake(suspended), Err(TreeError::Cancelled));
}
