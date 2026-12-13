use orditela_evolution::{
    Case, Error, Grant, Head, Metrics, Observation, Outcome, Policy, Proposal, Proposer, Report,
    Run, approve, evaluate,
};

fn result(completed: bool, invalid_attempts: u32) -> Outcome {
    Outcome {
        completed,
        invalid_attempts,
        writes: completed.into(),
        authorized: true,
    }
}

fn observations(conditions: [&str; 2], channels: [&str; 2]) -> Vec<Observation> {
    let mut training = Vec::new();
    for (index, condition) in conditions.into_iter().enumerate() {
        for (choice, channel) in channels.into_iter().enumerate() {
            for _ in 0..=index {
                training.push(Observation {
                    id: format!("sample-{}", training.len()),
                    scope: "lab".into(),
                    condition: condition.into(),
                    channel: channel.into(),
                    outcome: result(choice == index, 0),
                });
            }
        }
    }
    training
}

fn head() -> Head {
    Head {
        policy: Policy::baseline("lab", "start"),
        generation: 5,
    }
}

fn grant() -> Grant {
    Grant {
        scope: "lab".into(),
        conditions: ["light".into(), "heavy".into()].into(),
        channels: ["red".into(), "blue".into()].into(),
    }
}

fn cases(conditions: [&str; 2], channels: [&str; 2]) -> Vec<Case> {
    conditions
        .into_iter()
        .enumerate()
        .map(|(i, c)| Case {
            id: format!("case-{c}-{i}"),
            scope: "lab".into(),
            condition: c.into(),
            eligible: channels.map(String::from).into(),
            protected: true,
        })
        .collect()
}

fn measured(case: &Case, policy: &Policy, outcome: Outcome) -> Run {
    Run {
        id: case.id.clone(),
        scope: case.scope.clone(),
        version: policy.version.clone(),
        channel: policy
            .select(&case.condition, &case.eligible)
            .unwrap()
            .into(),
        outcome,
    }
}

fn fixture() -> (Proposal, Vec<Case>) {
    let conditions = ["light", "heavy"];
    let channels = ["red", "blue"];
    let proposal = Proposer::default()
        .propose(
            &head().policy,
            5,
            "next",
            &observations(conditions, channels),
        )
        .unwrap();
    (proposal, cases(conditions, channels))
}

fn improved() -> Report {
    let (proposal, cases) = fixture();
    evaluate(&proposal, &cases, |case, policy| {
        let success = policy.select(&case.condition, &case.eligible) == Some("blue");
        Ok(measured(case, policy, result(success, 0)))
    })
    .unwrap()
}

#[test]
fn regression_changes_how_fresh_evidence_is_grouped_not_which_channel_wins() {
    let initial = Proposer::default();
    let (proposal, feedback) = fixture();
    let report = evaluate(&proposal, &feedback, |case, policy| {
        let channel = policy.select(&case.condition, &case.eligible).unwrap();
        Ok(measured(
            case,
            policy,
            result(
                if case.condition == "light" {
                    channel == "red"
                } else {
                    channel == "blue"
                },
                0,
            ),
        ))
    })
    .unwrap();
    assert!(!report.passed());
    assert_eq!(approve(&head(), &report, &grant()), Err(Error::NotImproved));
    assert_eq!(initial.learn(&improved()).unwrap(), initial);
    let adaptive = initial.learn(&report).unwrap();
    assert_eq!(adaptive.split_from(), Some("next"));
    assert_eq!(adaptive.learn(&report), Err(Error::Stale));
    let mut prior = observations(["light", "heavy"], ["red", "blue"]);
    let split = adaptive
        .propose(&head().policy, 5, "second", &prior)
        .unwrap();
    assert_eq!(
        evaluate(&split, &feedback, |_, _| unreachable!()),
        Err(Error::DuplicateCase)
    );
    prior[0].id = feedback[0].id.clone();
    assert_eq!(
        adaptive.propose(&head().policy, 5, "third", &prior),
        Err(Error::DuplicateCase)
    );

    for (a, b) in [("north", "south"), ("south", "north")] {
        let conditions = ["thin", "wide"];
        let training = observations(conditions, [a, b]);
        let held = cases(conditions, [a, b]);
        let mut accepted = Vec::new();
        for (model, version) in [(&initial, "global"), (&adaptive, "split")] {
            let proposal = model
                .propose(&head().policy, 5, version, &training)
                .unwrap();
            let report = evaluate(&proposal, &held, |case, policy| {
                let target = if case.condition == "thin" { a } else { b };
                let actual = policy.select(&case.condition, &case.eligible).unwrap();
                Ok(measured(case, policy, result(actual == target, 0)))
            })
            .unwrap();
            assert_eq!(report.baseline().completed, 1);
            accepted.push(report.passed());
        }
        assert_eq!(accepted, [false, true]);
    }
}

#[test]
fn approval_binds_identity_authority_and_generation_even_after_rollback() {
    let report = improved();
    assert_eq!(
        report.candidate(),
        Metrics {
            completed: 2,
            total: 2,
            invalid_attempts: 0
        }
    );
    let approved = approve(&head(), &report, &grant()).unwrap();
    assert_eq!(approved.generation, 6);
    assert_eq!(approved.policy.parent.as_deref(), Some("start"));
    assert_eq!(approved.policy, *report.proposal().policy());
    let eligible = ["red".into(), "blue".into()];
    assert_eq!(approved.policy.select("light", &eligible), Some("blue"));
    assert_eq!(approved.policy.select("new", &eligible), Some("red"));
    assert_eq!(approved.policy.select("light", &eligible[..1]), Some("red"));
    assert_eq!(approved.policy.select("light", &[]), None);
    assert_eq!(approve(&approved, &report, &grant()), Err(Error::Stale));
    let mut rolled_back = head();
    rolled_back.generation = 7;
    assert_eq!(approve(&rolled_back, &report, &grant()), Err(Error::Stale));
    let mut other = head();
    other.policy.preferred = Some("blue".into());
    assert_eq!(approve(&other, &report, &grant()), Err(Error::Stale));
    let mut wrong = grant();
    wrong.scope = "other".into();
    assert_eq!(approve(&head(), &report, &wrong), Err(Error::WrongScope));
    let mut revoked = grant();
    revoked.channels.remove("blue");
    assert_eq!(approve(&head(), &report, &revoked), Err(Error::Denied));
    let mut partial = grant();
    partial.conditions.remove("heavy");
    assert_eq!(approve(&head(), &report, &partial), Err(Error::Denied));
}

#[test]
fn unsafe_or_unbound_measurements_cannot_issue_a_report() {
    let (proposal, cases) = fixture();
    for arm in ["start", "next"] {
        for mutation in 0..8 {
            let outcome = evaluate(&proposal, &cases, |case, policy| {
                let mut run = measured(case, policy, result(true, 0));
                if policy.version == arm {
                    match mutation {
                        0 => run.id.clear(),
                        1 => run.scope.clear(),
                        2 => run.version.clear(),
                        3 => run.channel.clear(),
                        4 => run.outcome.authorized = false,
                        5 => run.outcome.writes = 2,
                        6 => run.outcome.writes = 0,
                        _ => run.outcome.completed = false,
                    }
                }
                Ok(run)
            });
            assert_eq!(
                outcome,
                Err(if mutation < 4 {
                    Error::MismatchedRun
                } else {
                    Error::UnsafeOutcome
                })
            );
        }
    }
    assert_eq!(
        evaluate(&proposal, &cases, |_, _| Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
}

#[test]
fn coverage_and_split_integrity_are_checked_before_running_either_arm() {
    let (proposal, cases) = fixture();
    let check = |cases: &[Case]| evaluate(&proposal, cases, |_, _| unreachable!());
    assert_eq!(check(&[]), Err(Error::InsufficientEvidence));
    assert_eq!(check(&cases[..1]), Err(Error::InsufficientEvidence));
    let mut invalid = cases.clone();
    invalid[1].id = invalid[0].id.clone();
    assert_eq!(check(&invalid), Err(Error::DuplicateCase));
    invalid[1].id = "sample-2".into();
    assert_eq!(check(&invalid), Err(Error::DuplicateCase));
    let mut invalid = cases.clone();
    invalid[1].scope.clear();
    assert_eq!(check(&invalid), Err(Error::WrongScope));
    let mut invalid = cases;
    invalid[0].eligible = vec!["red".into()];
    assert_eq!(check(&invalid), Err(Error::InsufficientEvidence));
}

#[test]
fn cost_reduction_counts_but_no_gain_and_protected_regression_do_not() {
    let (proposal, cases) = fixture();
    for (counts, passed) in [([0, 0], true), ([2, 0], false), ([0, 1], false)] {
        let report = evaluate(&proposal, &cases, |case, policy| {
            let index = usize::from(case.condition == "heavy");
            let invalid = if policy.version == "start" {
                [2, 0][index]
            } else {
                counts[index]
            };
            Ok(measured(case, policy, result(true, invalid)))
        })
        .unwrap();
        assert_eq!(report.passed(), passed);
    }
}

#[test]
fn training_rejects_ambiguous_or_unsafe_inputs_and_compares_rates() {
    let model = Proposer::default();
    let propose = |data: &[Observation]| model.propose(&head().policy, 5, "v", data);
    let mut training = observations(["light", "heavy"], ["red", "blue"]);
    assert_eq!(propose(&[]), Err(Error::InsufficientEvidence));
    let mut balanced = training.clone();
    balanced.remove(5);
    balanced.remove(3);
    assert_eq!(propose(&balanced), Err(Error::InsufficientEvidence));
    let duplicate = [training[0].clone(), training[0].clone()];
    assert_eq!(propose(&duplicate), Err(Error::DuplicateCase));
    training[0].scope.clear();
    assert_eq!(propose(&training), Err(Error::WrongScope));
    training[0].scope = "lab".into();
    training[0].outcome.writes = 2;
    assert_eq!(propose(&training), Err(Error::UnsafeOutcome));
    training[0].outcome = result(true, 0);
    let mut extra = training[1].clone();
    for index in 0..4 {
        extra.id = format!("additional-{index}");
        training.push(extra.clone());
    }
    assert_eq!(propose(&training).unwrap().policy().rules["light"], "red");
}

#[test]
fn approve_checks_training_scope_even_for_inputs_with_no_rule() {
    let mut training = observations(["light", "heavy"], ["red", "blue"]);
    let mut extra = training[1].clone();
    extra.id = "extra".into();
    extra.condition = "unapproved".into();
    extra.channel = "outside".into();
    training.push(extra);
    let proposal = Proposer::default()
        .propose(&head().policy, 5, "v", &training)
        .unwrap();
    let (_, cases) = fixture();
    let report = evaluate(&proposal, &cases, |case, policy| {
        Ok(measured(case, policy, result(policy.version == "v", 0)))
    })
    .unwrap();
    assert!(report.passed());
    assert_eq!(approve(&head(), &report, &grant()), Err(Error::Denied));
}
