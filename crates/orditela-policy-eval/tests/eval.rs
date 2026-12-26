use orditela_policy_eval::{Budget, DiagnosticCode, Snapshot, Verifier, admit, load_json};
use orditela_policy_ir::{Graph, IR_VERSION, InputSpec, Node, Op, Type, Value};

fn routing_graph() -> Graph {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph
        .inputs
        .insert("condition".into(), InputSpec::new(Type::Text, 256));
    graph.inputs.insert(
        "eligible".into(),
        InputSpec::new(Type::List(Box::new(Type::Text)), 2_048),
    );
    graph.nodes.insert(
        "condition".into(),
        Node::new(Op::Input {
            input: "condition".into(),
        }),
    );
    graph.nodes.insert(
        "eligible".into(),
        Node::new(Op::Input {
            input: "eligible".into(),
        }),
    );
    graph.nodes.insert(
        "heavy-label".into(),
        Node::new(Op::Const {
            value: Value::text("heavy"),
        }),
    );
    graph.nodes.insert(
        "pinned".into(),
        Node::new(Op::Const {
            value: Value::text("reviewer"),
        }),
    );
    graph.nodes.insert(
        "is-heavy".into(),
        Node::new(Op::Eq {
            left: "condition".into(),
            right: "heavy-label".into(),
        }),
    );
    graph.nodes.insert(
        "fallback".into(),
        Node::new(Op::First {
            input: "eligible".into(),
        }),
    );
    graph.nodes.insert(
        "decision".into(),
        Node::new(Op::If {
            cond: "is-heavy".into(),
            then: "pinned".into(),
            r#else: "fallback".into(),
        }),
    );
    graph.outputs.insert("channel".into(), "decision".into());
    graph
}

fn snapshot(condition: &str) -> Snapshot {
    Snapshot::new()
        .with("condition", Value::text(condition))
        .with("eligible", Value::text_list(["writer", "reviewer"]))
}

fn first_code(error: orditela_policy_eval::AdmissionError) -> DiagnosticCode {
    error.diagnostics()[0].code
}

#[test]
fn valid_graph_evaluates_deterministically() {
    let admitted = admit(&routing_graph(), Budget::build_class()).unwrap();
    let first = admitted.evaluate(&snapshot("heavy")).unwrap();
    let second = admitted.evaluate(&snapshot("heavy")).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.outputs()["channel"], Value::text("reviewer"));
    assert_eq!(first.steps(), 14);
    assert_eq!(first.digest().len(), 64);
    assert_eq!(
        first.digest(),
        "d747c5191bd6081ed4b0cf2c9b87569d12cf7e64219fbe1daee4266edb2b6862"
    );
    assert_eq!(
        first.canonical_json(),
        "{\"digest\":\"d747c5191bd6081ed4b0cf2c9b87569d12cf7e64219fbe1daee4266edb2b6862\",\"outputs\":{\"channel\":{\"type\":\"text\",\"value\":\"reviewer\"}},\"peak_memory_bytes\":1816,\"steps\":14}"
    );
    assert_eq!(first.canonical_json(), second.canonical_json());

    let fallback = admitted.evaluate(&snapshot("light")).unwrap();
    assert_eq!(fallback.outputs()["channel"], Value::text("writer"));
    assert_ne!(fallback.digest(), first.digest());
}

#[test]
fn snapshot_construction_order_does_not_change_decision_summary() {
    let admitted = admit(&routing_graph(), Budget::build_class()).unwrap();
    let forward = snapshot("light");
    let reverse = Snapshot::new()
        .with("eligible", Value::text_list(["writer", "reviewer"]))
        .with("condition", Value::text("light"));
    assert_eq!(
        admitted.evaluate(&forward).unwrap().canonical_json(),
        admitted.evaluate(&reverse).unwrap().canonical_json()
    );
}

#[test]
fn admission_rejects_nondeterministic_environment_input() {
    let mut graph = routing_graph();
    graph.nodes.insert(
        "env-probe".into(),
        Node::new(Op::Env {
            name: Some("HOME".into()),
        }),
    );
    let error = admit(&graph, Budget::build_class()).unwrap_err();
    assert!(error.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == DiagnosticCode::NondeterministicInput
            && diagnostic.node.as_deref() == Some("env-probe")
    }));
}

#[test]
fn json_admission_rejects_time_random_and_host_probes() {
    for op in ["time", "random", "host"] {
        let source = format!(
            r#"{{"version":1,"inputs":{{}},"nodes":{{"probe":{{"op":"{op}"}}}},"outputs":{{"x":"probe"}}}}"#
        );
        let error = load_json(&source, Budget::build_class()).unwrap_err();
        assert_eq!(first_code(error), DiagnosticCode::NondeterministicInput);
    }
}

#[test]
fn admission_rejects_recursive_data_flow() {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph
        .nodes
        .insert("a".into(), Node::new(Op::Not { input: "b".into() }));
    graph
        .nodes
        .insert("b".into(), Node::new(Op::Not { input: "a".into() }));
    graph.outputs.insert("out".into(), "a".into());
    let error = admit(&graph, Budget::build_class()).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::RecursionBoundExceeded);
}

#[test]
fn admission_rejects_step_budget_before_evaluation() {
    let budget = Budget::new(13, Budget::build_class().max_memory_bytes, 512);
    let error = admit(&routing_graph(), budget).unwrap_err();
    assert_eq!(
        first_code(error.clone()),
        DiagnosticCode::StepBudgetExceeded
    );
    let diagnostic = &error.diagnostics()[0];
    assert_eq!(diagnostic.limit, Some(13));
    assert_eq!(diagnostic.actual, Some(14));
}

#[test]
fn admission_rejects_static_memory_budget_before_evaluation() {
    let budget = Budget::new(100, 1_000, 512);
    let error = admit(&routing_graph(), budget).unwrap_err();
    assert_eq!(
        first_code(error.clone()),
        DiagnosticCode::MemoryBudgetExceeded
    );
    assert!(error.diagnostics()[0].actual.unwrap() > 1_000);
}

#[test]
fn admission_rejects_excess_dependency_depth() {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph.nodes.insert(
        "start".into(),
        Node::new(Op::Const {
            value: Value::Bool(true),
        }),
    );
    for (id, input) in [("n1", "start"), ("n2", "n1"), ("n3", "n2")] {
        graph.nodes.insert(
            id.into(),
            Node::new(Op::Not {
                input: input.into(),
            }),
        );
    }
    graph.outputs.insert("out".into(), "n3".into());
    let error = admit(&graph, Budget::new(1_000, 1_000_000, 2)).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::DepthBudgetExceeded);
}

#[test]
fn json_admission_rejects_unknown_operation_fields() {
    let mut graph = routing_graph();
    graph.nodes.insert(
        "probe".into(),
        Node::new(Op::Input {
            input: "condition".into(),
        }),
    );
    let mut json: serde_json::Value = serde_json::from_str(&graph.to_canonical_json()).unwrap();
    json["nodes"]["probe"]["typo"] = serde_json::Value::Bool(true);
    let error = load_json(&json.to_string(), Budget::build_class()).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::InvalidIr);
}

#[test]
fn malformed_json_is_structured_admission_refusal() {
    let error = load_json("{not-json", Budget::build_class()).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::InvalidIr);
}

#[test]
fn exact_snapshot_shape_and_types_are_enforced() {
    let admitted = admit(&routing_graph(), Budget::build_class()).unwrap();
    let missing = admitted.evaluate(&Snapshot::new()).unwrap_err();
    assert_eq!(missing.diagnostic().code, DiagnosticCode::MissingInput);

    let extra = snapshot("light").with("host", Value::text("not-accepted"));
    let extra = admitted.evaluate(&extra).unwrap_err();
    assert_eq!(extra.diagnostic().code, DiagnosticCode::ExtraneousInput);

    let wrong = Snapshot::new()
        .with("condition", Value::Bool(true))
        .with("eligible", Value::text_list(["writer", "reviewer"]));
    let wrong = admitted.evaluate(&wrong).unwrap_err();
    assert_eq!(wrong.diagnostic().code, DiagnosticCode::TypeMismatch);
}

#[test]
fn empty_list_matches_any_declared_list_element_type() {
    let admitted = admit(&routing_graph(), Budget::build_class()).unwrap();
    let empty = Snapshot::new()
        .with("condition", Value::text("light"))
        .with("eligible", Value::List(vec![]));
    let error = admitted.evaluate(&empty).unwrap_err();
    // Shape admission accepts the empty list; selecting its first element is a
    // deterministic domain error rather than a type-system violation.
    assert_eq!(error.diagnostic().code, DiagnosticCode::EmptyInput);
}

#[test]
fn declared_input_memory_bound_is_enforced() {
    let admitted = admit(&routing_graph(), Budget::build_class()).unwrap();
    let large = Snapshot::new()
        .with("condition", Value::text("x".repeat(1_000)))
        .with("eligible", Value::text_list(["writer", "reviewer"]));
    let error = admitted.evaluate(&large).unwrap_err();
    assert_eq!(error.diagnostic().code, DiagnosticCode::InputTooLarge);
}

#[test]
fn large_fixed_index_is_out_of_bounds_without_platform_width_conversion() {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph.inputs.insert(
        "items".into(),
        InputSpec::new(Type::List(Box::new(Type::Text)), 1_024),
    );
    graph.nodes.insert(
        "items".into(),
        Node::new(Op::Input {
            input: "items".into(),
        }),
    );
    graph.nodes.insert(
        "pick".into(),
        Node::new(Op::Index {
            input: "items".into(),
            index: u64::MAX,
        }),
    );
    graph.outputs.insert("item".into(), "pick".into());

    let admitted = admit(&graph, Budget::build_class()).unwrap();
    let snapshot = Snapshot::new().with("items", Value::text_list(["writer"]));
    let error = admitted.evaluate(&snapshot).unwrap_err();
    assert_eq!(error.diagnostic().code, DiagnosticCode::IndexOutOfBounds);
    assert_eq!(error.diagnostic().limit, Some(1));
    assert_eq!(error.diagnostic().actual, Some(u64::MAX));
}

#[test]
fn diagnostic_codes_have_stable_machine_readable_json() {
    let mut graph = routing_graph();
    graph.nodes.insert("clock".into(), Node::new(Op::Time));
    let error = admit(&graph, Budget::build_class()).unwrap_err();
    let diagnostic = &error.diagnostics()[0];
    let json = serde_json::to_value(diagnostic).unwrap();
    assert_eq!(json["code"], "nondeterministic_input");
    assert_eq!(json["node"], "clock");
    assert!(json["message"].is_string());
}

#[test]
fn verifier_output_is_deterministic_for_same_invalid_graph() {
    let mut graph = routing_graph();
    graph.nodes.insert("clock".into(), Node::new(Op::Time));
    let verifier = Verifier::new(Budget::build_class());
    assert_eq!(
        verifier.verify(&graph).unwrap_err(),
        verifier.verify(&graph).unwrap_err()
    );
}

#[test]
fn admission_memory_bound_covers_scalar_cache_and_output_materialization() {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph.nodes.insert(
        "x".into(),
        Node::new(Op::Const {
            value: Value::Int(1),
        }),
    );
    graph.outputs.insert("out".into(), "x".into());

    let probed = admit(&graph, Budget::new(16, u64::MAX, 16)).unwrap();
    let required = probed.plan().required_memory();
    let admitted = admit(&graph, Budget::new(16, required, 16)).unwrap();
    let decision = admitted.evaluate(&Snapshot::new()).unwrap();
    assert_eq!(decision.peak_memory_bytes(), required);

    let error = admit(&graph, Budget::new(16, required - 1, 16)).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::MemoryBudgetExceeded);
}

#[test]
fn memory_admission_does_not_saturate_worst_case_bound_into_budget() {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    for name in ["a", "b"] {
        graph
            .inputs
            .insert(name.into(), InputSpec::new(Type::Any, u64::MAX));
    }
    graph
        .nodes
        .insert("x".into(), Node::new(Op::Const { value: Value::Null }));
    graph.outputs.insert("out".into(), "x".into());

    let error = admit(&graph, Budget::new(16, u64::MAX, 16)).unwrap_err();
    assert_eq!(first_code(error), DiagnosticCode::MemoryBudgetExceeded);
}
