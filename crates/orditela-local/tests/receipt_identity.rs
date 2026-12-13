use orditela_local::{
    Effect, EffectId, Executor, Invocation, LocalHost, Outcome, Receipt, Role, Write,
};

/// Deliberately has no deduplication: any second execute is an observable bug.
struct Unreliable {
    executed: Vec<EffectId>,
    lookup: Option<Receipt<Outcome>>,
}

impl Executor<Write, Outcome> for Unreliable {
    fn execute(&mut self, op: &Invocation<Write>) -> Option<Receipt<Outcome>> {
        self.executed.push(op.id.clone());
        None
    }

    fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Outcome>> {
        self.lookup.clone()
    }
}

#[test]
fn recovery_checks_the_original_identity_even_without_executor_deduplication() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let mut directory = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(&dir).unwrap();
    let mut host = LocalHost::open(&dir).unwrap();
    let run = host.admit("note", 0, "one update").unwrap();
    let reviewer = host.bind(&run, Role::Reviewer).unwrap();
    host.comment(&reviewer, "Reviewed.").unwrap();
    let writer = host.bind(&run, Role::Writer).unwrap();
    let permit = host.prepare(&writer).unwrap();
    let mut peer = Unreliable {
        executed: Vec::new(),
        lookup: None,
    };
    let uncertain = host.publish(&permit, &mut peer).unwrap();
    let original = peer.executed[0].clone();
    assert_eq!(uncertain, Effect::InDoubt(original.clone()));
    assert_eq!(host.publish(&permit, &mut peer).unwrap(), uncertain);
    drop(host);

    let mut host = LocalHost::open(&dir).unwrap();
    let mut foreign = original.clone();
    foreign.attempt += 1;
    peer.lookup = Some(Receipt {
        id: foreign,
        outcome: Outcome::Published(1),
    });
    assert_eq!(host.recover(&run, &mut peer).unwrap(), uncertain);
    let valid = Receipt {
        id: original.clone(),
        outcome: Outcome::Published(1),
    };
    peer.lookup = Some(valid.clone());
    assert_eq!(
        host.recover(&run, &mut peer).unwrap(),
        Effect::Settled(valid.clone())
    );
    peer.lookup = None;
    assert_eq!(
        host.recover(&run, &mut peer).unwrap(),
        Effect::Settled(valid)
    );
    assert_eq!(peer.executed, [original]);
}
