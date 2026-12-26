use orditela_policy_ir::{Graph, IR_VERSION, InputSpec, Node, Op, Type, Value};

fn graph() -> Graph {
    let mut graph = Graph {
        version: IR_VERSION,
        ..Graph::default()
    };
    graph
        .inputs
        .insert("condition".into(), InputSpec::new(Type::Text, 128));
    graph.nodes.insert(
        "condition".into(),
        Node::new(Op::Input {
            input: "condition".into(),
        }),
    );
    graph.nodes.insert(
        "answer".into(),
        Node::new(Op::Const {
            value: Value::text("stable"),
        }),
    );
    graph.outputs.insert("channel".into(), "answer".into());
    graph
}

#[test]
fn canonical_json_is_byte_stable() {
    let first = graph().to_canonical_json();
    let second = graph().to_canonical_json();
    assert_eq!(first, second);
    assert!(first.find("\"nodes\"").unwrap() < first.find("\"outputs\"").unwrap());
    assert!(first.find("\"version\":1").is_some());
}

#[test]
fn json_round_trip_preserves_graph() {
    let graph = graph();
    let parsed = Graph::from_json(&graph.to_canonical_json()).unwrap();
    assert_eq!(parsed, graph);
}

#[test]
fn logical_memory_uses_fixed_platform_neutral_units() {
    assert_eq!(Value::Bool(true).logical_memory(), 8);
    assert_eq!(Value::Int(1).logical_memory(), 16);
    assert_eq!(Value::text("abc").logical_memory(), 19);
}

#[test]
fn heterogeneous_list_type_inference_does_not_treat_null_as_absent() {
    let mixed = Value::List(vec![Value::Null, Value::text("x")]);
    assert_eq!(mixed.ty(), Type::List(Box::new(Type::Any)));
    let empty = Value::List(vec![]);
    assert_eq!(empty.ty(), Type::List(Box::new(Type::Null)));
}
