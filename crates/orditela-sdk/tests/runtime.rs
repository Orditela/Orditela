use orditela_sdk::runtime::{Runtime, Store};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::BTreeMap, io, rc::Rc};

#[derive(Default)]
struct Data {
    records: BTreeMap<String, (u64, Vec<u8>)>,
    reject: Option<String>,
}
#[derive(Clone, Default)]
struct Memory(Rc<RefCell<Data>>);
impl Store for Memory {
    fn load(&self, key: &str) -> io::Result<(u64, Vec<u8>)> {
        Ok(self
            .0
            .borrow()
            .records
            .get(key)
            .cloned()
            .unwrap_or_default())
    }
    fn compare_exchange(&mut self, key: &str, expected: u64, next: &[u8]) -> io::Result<bool> {
        let mut data = self.0.borrow_mut();
        if data.reject.as_deref() == Some(key) {
            data.reject = None;
            return Ok(false);
        }
        let record = data.records.entry(key.into()).or_default();
        if record.0 != expected {
            return Ok(false);
        }
        *record = (expected + 1, next.into());
        Ok(true)
    }
}
type Host = Runtime<Memory>;

fn quiet(host: &mut Host, cmd: Value) -> Value {
    host.request(cmd, |_| panic!("unexpected executor request"))
        .unwrap()
}
fn refuse(host: &mut Host, cmd: Value) {
    host.request(cmd, |_| panic!("denied action reached executor"))
        .unwrap_err();
}
fn open(db: Memory) -> Host {
    let mut host = Host::new(db);
    let cat = quiet(
        &mut host,
        json!({"op":"open","domain":"lab","channels":["a","b","c"],"allowed":["a","b"],"ceiling":3,"learn":["small","large"]}),
    );
    quiet(&mut host, json!({"op":"load","plugin":"a".repeat(64)}));
    if cat["generation"] == 0 {
        quiet(
            &mut host,
            json!({"op":"activate","plugin":"a".repeat(64),"expected":0}),
        );
    }
    host
}
fn begin(id: i64, context: &str, input: &str, channels: &[&str]) -> Value {
    json!({"op":"begin","run":id,"kind":"call-tool","context":context,"payload":input,"channels":channels,"binding":"permit"})
}
fn execute(id: i64) -> Value {
    json!({"op":"execute","run":id,"binding":"permit"})
}

#[test]
fn commit_failure_does_not_turn_a_lost_answer_into_permission_to_retry() {
    let db = Memory::default();
    let mut h = open(db.clone());
    let admitted = quiet(&mut h, begin(1, "small", "item", &["a"]));
    db.0.borrow_mut().reject = Some("run:1".into());
    refuse(&mut h, execute(1));
    let mut writes = Vec::new();
    h.request(execute(1), |event| {
        assert_eq!(event["event"], "dispatch");
        assert_eq!(event["effect"], admitted["effect"]);
        writes.push(event.clone());
        db.0.borrow_mut().reject = Some("run:1".into());
        Some(json!({"effect":event["effect"],"outcome":"stored"}))
    })
    .unwrap_err();
    drop(h);
    let mut h = open(db);
    assert_eq!(quiet(&mut h, execute(1))["state"], "in_doubt");
    quiet(&mut h, json!({"op":"cancel","run":1}));
    quiet(&mut h, json!({"op":"revoke","channel":"a"}));
    let recover = json!({"op":"recover","run":1});
    for key in [json!("wrong"), writes[0]["effect"].clone()] {
        let data = h
            .request(recover.clone(), |event| {
                assert_eq!(event["event"], "lookup");
                Some(json!({"effect":key,"outcome":"stored"}))
            })
            .unwrap();
        assert_eq!(data["cancelled"], true);
        assert_eq!(
            data["state"],
            if key == "wrong" {
                "in_doubt"
            } else {
                "settled"
            }
        );
    }
    assert_eq!(quiet(&mut h, recover)["outcome"], "stored");
    assert_eq!(writes.len(), 1);
}

#[test]
fn manifest_and_grants_are_rechecked_without_rebinding_suspended_work() {
    let db = Memory::default();
    let mut h = open(db.clone());
    refuse(&mut h, begin(1, "small", "item", &["unknown", "c"]));
    let mut wrong = begin(1, "small", "item", &["a"]);
    wrong["kind"] = json!("write-artifact");
    refuse(&mut h, wrong);
    refuse(&mut h, json!({"op":"grant","channel":"c"}));
    quiet(&mut h, begin(1, "small", "item", &["a"]));
    quiet(&mut h, json!({"op":"yield","run":1}));
    drop(h);
    let mut h = open(db);
    refuse(&mut h, execute(1));
    refuse(&mut h, json!({"op":"resume","run":1,"binding":"different"}));
    quiet(&mut h, json!({"op":"revoke","channel":"a"}));
    quiet(&mut h, json!({"op":"grant","channel":"a"}));
    refuse(&mut h, json!({"op":"resume","run":1,"binding":"permit"}));
    refuse(
        &mut h,
        json!({"op":"open","domain":"lab","channels":["a","b","c"],"allowed":["a","b","c"],"ceiling":2}),
    );
    assert_eq!(
        quiet(&mut h, json!({"op":"cancel","run":1}))["state"],
        "stopped"
    );
}

fn pair(h: &mut Host, n: i64, context: &str, winner: &str) {
    pair_for(h, n, context, winner, "call-tool");
}
fn pair_for(h: &mut Host, n: i64, context: &str, winner: &str, kind: &str) {
    for (id, channel) in [(n, "a"), (n + 1, "b")] {
        let mut request = begin(id, context, &format!("input-{n}"), &[channel]);
        request["kind"] = json!(kind);
        quiet(h, request);
        let task=h.request(execute(id),|event|{
            assert_eq!(event["channel"],channel);
            Some(json!({"effect":event["effect"],"outcome":if channel==winner{"committed"}else{"declined"}}))
        }).unwrap();
        let ok = task["outcome"] == "committed";
        quiet(
            h,
            json!({"op":"observe","run":id,"completed":ok,"authorized":true,"writes":u32::from(ok),"invalid_attempts":u32::from(!ok)}),
        );
    }
}
fn experiment(n: i64) -> Value {
    json!({"op":"evolve","expected":0,"training":[1,2,3,4,5,6],"cases":[
        {"id":format!("small-{n}"),"runs":[n+1,n],"protected":true},
        {"id":format!("large-{n}"),"runs":[n+2,n+3],"protected":true}]})
}

fn simple(case: &str) -> Value {
    json!({"op":"evolve","expected":0,"training":[1,2],"cases":[{"id":case,"runs":[3,4],"protected":true}]})
}

#[test]
fn logical_case_ids_do_not_alias_physical_run_ids() {
    let mut h = open(Memory::default());
    pair(&mut h, 1, "small", "b");
    pair(&mut h, 3, "small", "b");
    assert_eq!(quiet(&mut h, simple("1"))["activated"], true);
}

fn learned(db: Memory) -> Host {
    let mut h = open(db);
    pair(&mut h, 1, "small", "b");
    pair(&mut h, 3, "small", "b");
    assert_eq!(quiet(&mut h, simple("hold"))["activated"], true);
    assert_eq!(
        quiet(&mut h, begin(5, "small", "before", &["a", "b"]))["channel"],
        "b"
    );
    h
}

#[test]
fn learned_order_is_scoped_to_the_evaluated_effect_kind() {
    let db = Memory::default();
    drop(learned(db.clone()));
    let mut h = open(db);
    let mut model = begin(6, "small", "new", &["a", "b"]);
    model["kind"] = json!("call-model");
    let result = quiet(&mut h, model);
    assert_eq!(result["channel"], "a");
    assert_eq!(result["policy"], 0);
}

#[test]
fn rollback_targets_only_the_requested_action_and_preserves_inflight_work() {
    let db = Memory::default();
    let mut h = learned(db.clone());
    pair_for(&mut h, 6, "small", "b", "call-model");
    pair_for(&mut h, 8, "small", "b", "call-model");
    let published = quiet(
        &mut h,
        json!({"op":"evolve","expected":1,"training":[6,7],
        "cases":[{"id":"model","runs":[8,9],"protected":true}]}),
    );
    assert_eq!(published["policy_generation"], 2);
    let mut model = begin(10, "small", "before", &["a", "b"]);
    model["kind"] = json!("call-model");
    assert_eq!(quiet(&mut h, model.clone())["policy"], 2);
    drop(h);
    let mut h = open(db);
    refuse(&mut h, json!({"op":"rollback","expected":2,"policy":0}));
    assert_eq!(
        quiet(&mut h, json!({"op":"catalog"}))["policies"],
        json!({"call-tool":1,"call-model":2})
    );
    refuse(
        &mut h,
        json!({"op":"rollback","expected":2,"policy":1,"kind":"call-model"}),
    );
    let first = quiet(
        &mut h,
        json!({"op":"rollback","expected":2,"policy":0,"kind":"call-model"}),
    );
    assert_eq!(first["policies"], json!({"call-tool":1,"call-model":0}));
    model["run"] = json!(11);
    assert_eq!(quiet(&mut h, model)["channel"], "a");
    assert_eq!(
        quiet(&mut h, begin(12, "small", "mid", &["a", "b"]))["channel"],
        "b"
    );
    refuse(
        &mut h,
        json!({"op":"rollback","expected":2,"policy":0,"kind":"call-tool"}),
    );
    let second = quiet(
        &mut h,
        json!({"op":"rollback","expected":3,"policy":0,"kind":"call-tool"}),
    );
    assert_eq!(second["policies"], json!({"call-tool":0,"call-model":0}));
    assert_eq!(second["policy_generation"], 4);
    assert_eq!(
        quiet(&mut h, begin(13, "small", "after", &["a", "b"]))["channel"],
        "a"
    );
    for (run, version) in [(5, 1), (10, 2), (12, 1)] {
        let pinned = quiet(&mut h, json!({"op":"inspect","run":run}));
        assert_eq!(pinned["policy"], version);
        assert_eq!(pinned["channel"], "b");
    }
}

#[test]
fn switching_plugin_or_reactivating_its_bytes_never_inherits_unproven_rules() {
    let db = Memory::default();
    let mut h = learned(db.clone());
    quiet(&mut h, json!({"op":"load","plugin":"b".repeat(64)}));
    quiet(
        &mut h,
        json!({"op":"activate","plugin":"b".repeat(64),"expected":1}),
    );
    drop(h);
    let mut h = open(db);
    quiet(&mut h, json!({"op":"load","plugin":"b".repeat(64)}));
    assert_eq!(
        quiet(&mut h, begin(6, "small", "new", &["a", "b"]))["channel"],
        "a"
    );
    let cat = quiet(&mut h, json!({"op":"catalog"}));
    refuse(
        &mut h,
        json!({"op":"rollback","expected":cat["policy_generation"],"policy":1}),
    );
    quiet(
        &mut h,
        json!({"op":"activate","plugin":"a".repeat(64),"expected":2}),
    );
    assert_eq!(
        quiet(&mut h, begin(7, "small", "new", &["a", "b"]))["channel"],
        "a"
    );
    let old = h
        .request(execute(5), |event| {
            assert_eq!(event["generation"], 1);
            assert_eq!(event["policy"], 1);
            assert_eq!(event["channel"], "b");
            Some(json!({"effect":event["effect"],"outcome":"original"}))
        })
        .unwrap();
    assert_eq!(old["outcome"], "original");
}

#[test]
fn feedback_survives_restart_and_publication_is_atomic() {
    let db = Memory::default();
    let mut h = open(db.clone());
    for (n, c, w) in [
        (1, "small", "b"),
        (3, "small", "b"),
        (5, "large", "a"),
        (7, "small", "b"),
        (9, "large", "a"),
        (11, "small", "b"),
        (13, "large", "a"),
    ] {
        pair(&mut h, n, c, w)
    }
    refuse(&mut h, experiment(1));
    let mut crossed = experiment(7);
    crossed["cases"][0]["runs"] = json!([7, 12]);
    refuse(&mut h, crossed);
    let rejected = quiet(&mut h, experiment(7));
    assert_eq!(rejected["activated"], false);
    assert_eq!(rejected["policy"], 0);
    assert_eq!(rejected["split_from"], 1);
    drop(h);
    let mut h = open(db.clone());
    refuse(&mut h, experiment(7));
    db.0.borrow_mut().reject = Some("catalog".into());
    refuse(&mut h, experiment(11));
    assert_eq!(quiet(&mut h, json!({"op":"catalog"}))["round"], 1);
    refuse(&mut h, json!({"op":"history","round":2}));
    let approved = quiet(&mut h, experiment(11));
    assert_eq!(approved["activated"], true);
    assert_eq!(approved["policy"], 2);
    assert_eq!(approved["baseline"]["completed"], 1);
    assert_eq!(approved["measured"]["completed"], 2);
    refuse(&mut h, experiment(11));
    assert_eq!(
        quiet(&mut h, begin(15, "small", "new", &["a", "b"]))["channel"],
        "b"
    );
    assert_eq!(
        quiet(&mut h, begin(16, "large", "new", &["b", "a"]))["channel"],
        "a"
    );
    refuse(&mut h, json!({"op":"rollback","expected":1,"policy":1}));
    quiet(&mut h, json!({"op":"rollback","expected":1,"policy":0}));
    assert_eq!(
        quiet(&mut h, begin(17, "small", "new", &["a", "b"]))["channel"],
        "a"
    );
    assert_eq!(quiet(&mut h, json!({"op":"inspect","run":15}))["policy"], 2);
    assert_eq!(
        quiet(&mut h, json!({"op":"history","round":2}))["decision"],
        approved
    );
}
