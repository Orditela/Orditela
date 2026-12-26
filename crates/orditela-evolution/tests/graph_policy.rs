use orditela_evolution::{GraphPolicy, GraphPolicyError};
use orditela_policy_eval::{Budget, DiagnosticCode};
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

fn eligible() -> Vec<String> {
    vec!["writer".into(), "reviewer".into()]
}

#[test]
fn kernel_policy_selects_channels_through_verified_graph() {
    let policy = GraphPolicy::admit(&routing_graph(), Budget::build_class()).unwrap();
    assert_eq!(policy.select("heavy", &eligible()).unwrap(), "reviewer");
    assert_eq!(policy.select("light", &eligible()).unwrap(), "writer");

    let (channel, decision) = policy.select_with_decision("heavy", &eligible()).unwrap();
    assert_eq!(channel, "reviewer");
    assert_eq!(decision.steps(), 14);
    assert_eq!(
        decision.digest(),
        "d747c5191bd6081ed4b0cf2c9b87569d12cf7e64219fbe1daee4266edb2b6862"
    );
}

#[test]
fn graph_cannot_escape_host_eligibility_boundary() {
    let policy = GraphPolicy::admit(&routing_graph(), Budget::build_class()).unwrap();
    let only_writer = vec!["writer".to_owned()];
    assert_eq!(
        policy.select("heavy", &only_writer),
        Err(GraphPolicyError::IneligibleChannel("reviewer".into()))
    );
}

#[test]
fn kernel_admission_preserves_structured_verifier_codes() {
    let mut graph = routing_graph();
    graph
        .nodes
        .insert("environment".into(), Node::new(Op::Random));
    let error = GraphPolicy::admit(&graph, Budget::build_class()).unwrap_err();
    assert_eq!(
        error.diagnostics()[0].code,
        DiagnosticCode::NondeterministicInput
    );
}

#[test]
fn json_policy_loading_uses_same_admission_gate() {
    let source = routing_graph().to_canonical_json();
    let policy = GraphPolicy::load_json(&source, Budget::build_class()).unwrap();
    assert_eq!(policy.select("light", &eligible()).unwrap(), "writer");

    let tight = Budget::new(13, 1_000_000, 512);
    let error = GraphPolicy::load_json(&source, tight).unwrap_err();
    assert_eq!(
        error.diagnostics()[0].code,
        DiagnosticCode::StepBudgetExceeded
    );
}
