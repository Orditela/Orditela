//! Compiled separately by each host. Only the Store contract and the public
//! process protocol are visible here, not either storage implementation.
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use orditela_sdk::runtime::Store;
use serde_json::{Value, json};

use super::{BINARY, Host};

pub(super) fn serialize_process_spawns() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn per_key_cas_is_exclusive_durable_and_binary_safe() {
    let _serial = serialize_process_spawns();
    let dir = tempfile::tempdir().unwrap();
    let mut store = Host::open(dir.path()).unwrap();
    assert!(Host::open(dir.path()).is_err());
    let key = "δ \n\0";
    assert_eq!(store.load(key).unwrap(), (0, vec![]));
    assert!(!store.compare_exchange(key, 1, b"stale").unwrap());
    assert!(store.compare_exchange(key, 0, &[255, 0, 10]).unwrap());
    assert!(store.compare_exchange("other", 0, &[]).unwrap());
    assert!(!store.compare_exchange(key, 0, b"stale").unwrap());
    drop(store);
    let mut store = Host::open(dir.path()).unwrap();
    assert_eq!(store.load(key).unwrap(), (1, vec![255, 0, 10]));
    assert!(store.compare_exchange(key, 1, b"next").unwrap());
    assert!(!store.compare_exchange(key, 1, b"stale").unwrap());
    drop(store);
    let store = Host::open(dir.path()).unwrap();
    assert_eq!(store.load(key).unwrap(), (2, b"next".to_vec()));
    assert_eq!(store.load("other").unwrap(), (1, vec![]));
}

struct Runtime {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config() -> Value {
    json!({"op":"open","domain":"lab","channels":["a","b","denied"],
        "allowed":["a","b"],"ceiling":2,"learn":["small"]})
}

fn begin(run: u64, channels: &[&str]) -> Value {
    json!({"op":"begin","run":run,"channels":channels,"kind":"call-tool",
        "context":"small","payload":payload(run),"binding":"lease"})
}

fn payload(run: u64) -> String {
    format!("task {run}\ninput")
}

fn execute(run: u64) -> Value {
    json!({"op":"execute","run":run,"binding":"lease"})
}

fn resume(run: u64) -> Value {
    json!({"op":"resume","run":run,"binding":"lease"})
}

impl Runtime {
    fn open(path: &Path) -> Self {
        let mut child = Command::new(BINARY)
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut host = Self { child, output };
        host.ok(config());
        host
    }

    fn close(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }

    fn exchange(&mut self, input: Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{input}").unwrap();
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0, "{input}");
        serde_json::from_str(&line).unwrap()
    }

    fn ok(&mut self, input: Value) -> Value {
        let reply = self.exchange(input);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["data"].clone()
    }

    fn refuse(&mut self, input: Value) {
        let reply = self.exchange(input);
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(reply["error"].is_string());
    }

    fn activate(&mut self, plugin: &str, expected: u64) {
        self.ok(json!({"op":"load","plugin":plugin}));
        let catalog = self.ok(json!({"op":"activate","plugin":plugin,"expected":expected}));
        assert_eq!(catalog["plugin"], plugin);
        assert_eq!(catalog["generation"], expected + 1);
    }

    fn dispatch(&mut self, command: Value, pinned: &Value) -> Value {
        self.dispatch_payload(command, pinned, &payload(pinned["run"].as_u64().unwrap()))
    }

    fn dispatch_payload(&mut self, command: Value, pinned: &Value, expected: &str) -> Value {
        let request = self.exchange(command);
        assert_eq!(request["event"], "dispatch", "{request}");
        for field in [
            "effect",
            "run",
            "kind",
            "plugin",
            "generation",
            "policy",
            "binding",
            "channel",
            "context",
        ] {
            assert_eq!(request[field], pinned[field], "{field}: {request}");
        }
        assert_eq!(request["payload"], expected);
        request
    }
}

// A separate resource owner: every dispatch appends, including duplicates.
// Receipts survive a killed host and are not inferred from its journal.
#[derive(Default)]
struct Resource {
    writes: Vec<Value>,
}

impl Resource {
    fn commit(&mut self, request: &Value) -> Value {
        assert_eq!(request["event"], "dispatch");
        let receipt =
            json!({"effect":request["effect"],"outcome":format!("write-{}", self.writes.len())});
        self.writes.push(receipt.clone());
        receipt
    }

    fn settle(&mut self, host: &mut Runtime, command: Value, pinned: &Value) {
        let request = host.dispatch(command, pinned);
        let receipt = self.commit(&request);
        let settled = host.ok(receipt.clone());
        assert_eq!(settled["state"], "settled");
        assert_eq!(settled["outcome"], receipt["outcome"]);
    }
}

#[test]
fn discovery_is_not_permission_and_a_regrant_does_not_revive_a_lease() {
    let _serial = serialize_process_spawns();
    let dir = tempfile::tempdir().unwrap();
    let mut host = Runtime::open(dir.path());
    let version = "a".repeat(64);
    host.activate(&version, 0);
    host.refuse(begin(1, &["unknown"]));
    host.refuse(begin(2, &["denied"]));
    host.refuse(json!({"op":"grant","channel":"denied"}));
    let mut other = config();
    other["domain"] = json!("other");
    host.refuse(other);
    let mut forbidden = begin(3, &["a"]);
    forbidden["kind"] = json!("call-model");
    host.refuse(forbidden);
    let pinned = host.ok(begin(4, &["unknown", "denied", "b"]));
    assert_eq!(pinned["channel"], "b");
    host.refuse(json!({"op":"execute","run":4,"binding":"changed"}));
    let mut changed = begin(4, &["unknown", "denied", "b"]);
    changed["payload"] = json!("other");
    host.refuse(changed);
    assert_eq!(host.ok(json!({"op":"yield","run":4}))["state"], "yielded");
    host.close();
    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    host.ok(json!({"op":"revoke","channel":"b"}));
    host.refuse(resume(4));
    host.close();
    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    host.refuse(begin(5, &["b"]));
    host.ok(json!({"op":"grant","channel":"b"}));
    host.refuse(resume(4));
    let fresh = host.ok(begin(6, &["b"]));
    let mut resource = Resource::default();
    resource.settle(&mut host, execute(6), &fresh);
    assert_eq!(resource.writes.len(), 1);
    host.close();
}

#[test]
fn switch_restart_missing_version_and_rollback_preserve_pins() {
    let _serial = serialize_process_spawns();
    let dir = tempfile::tempdir().unwrap();
    let mut host = Runtime::open(dir.path());
    let first = "a".repeat(64);
    let second = "b".repeat(64);
    host.activate(&first, 0);
    let old = host.ok(begin(1, &["a"]));
    host.ok(json!({"op":"yield","run":1}));
    host.activate(&second, 1);
    host.refuse(json!({"op":"activate","plugin":first,"expected":1}));
    let new = host.ok(begin(2, &["a"]));
    assert_eq!(new["plugin"], second);
    assert_eq!(new["generation"], 2);
    let mut resource = Resource::default();
    resource.settle(&mut host, execute(2), &new);
    host.close();
    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":second}));
    host.refuse(resume(1));
    assert_eq!(host.ok(json!({"op":"inspect","run":1}))["state"], "yielded");
    host.ok(json!({"op":"load","plugin":first}));
    resource.settle(&mut host, resume(1), &old);
    host.activate(&first, 2);
    let after = host.ok(begin(3, &["a"]));
    assert_eq!(after["plugin"], first);
    assert_eq!(after["generation"], 3);
    assert_eq!(host.ok(json!({"op":"inspect","run":2}))["plugin"], second);
    host.ok(json!({"op":"cancel","run":3}));
    assert_eq!(host.ok(json!({"op":"inspect","run":3}))["state"], "stopped");
    assert_eq!(resource.writes.len(), 2);
    host.close();
}

#[test]
fn killed_after_external_commit_can_only_lookup_the_original_effect() {
    let _serial = serialize_process_spawns();
    let dir = tempfile::tempdir().unwrap();
    let version = "a".repeat(64);
    let mut host = Runtime::open(dir.path());
    host.activate(&version, 0);
    let pinned = host.ok(begin(7, &["a"]));
    let request = host.dispatch(execute(7), &pinned);
    let mut resource = Resource::default();
    let receipt = resource.commit(&request);
    drop(host);

    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    let inspect = json!({"op":"inspect","run":7});
    let recover = json!({"op":"recover","run":7});
    assert_eq!(host.ok(inspect.clone())["state"], "in_doubt");
    assert_eq!(host.ok(execute(7))["state"], "in_doubt");
    let cancelled = host.ok(json!({"op":"cancel","run":7}));
    assert_eq!(cancelled["state"], "in_doubt");
    assert_eq!(cancelled["cancelled"], true);
    let mut lookup = request;
    lookup["event"] = json!("lookup");
    for evidence in [
        json!({"effect":receipt["effect"],"outcome":null}),
        json!({"effect":"unrelated","outcome":"wrong"}),
    ] {
        assert_eq!(host.exchange(recover.clone()), lookup);
        let unknown = host.ok(evidence);
        assert_eq!(unknown["state"], "in_doubt");
        assert!(unknown["outcome"].is_null());
    }
    assert_eq!(host.exchange(recover.clone()), lookup);
    let settled = host.ok(receipt.clone());
    assert_eq!(settled["state"], "settled");
    assert_eq!(settled["cancelled"], true);
    assert_eq!(settled["outcome"], receipt["outcome"]);
    host.close();
    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    assert_eq!(host.ok(recover), settled);
    assert_eq!(host.ok(execute(7)), settled);
    assert_eq!(host.ok(inspect), settled);
    assert_eq!(resource.writes.len(), 1);
    host.close();
}

#[test]
fn policy_change_and_rollback_apply_to_new_work_only() {
    let _serial = serialize_process_spawns();
    let dir = tempfile::tempdir().unwrap();
    let version = "a".repeat(64);
    let mut host = Runtime::open(dir.path());
    host.activate(&version, 0);
    let mut resource = Resource::default();
    let old = host.ok(begin(1, &["a", "b"]));
    assert_eq!(old["channel"], "a");
    assert_eq!(old["policy"], 0);
    host.ok(json!({"op":"yield","run":1}));
    for (run, channel, input) in [
        (2, "a", "train-1"),
        (3, "b", "train-1"),
        (4, "a", "train-2"),
        (5, "b", "train-2"),
        (6, "a", "hold-1"),
        (7, "b", "hold-1"),
        (8, "a", "hold-2"),
        (9, "b", "hold-2"),
    ] {
        let mut task = begin(run, &[channel]);
        task["payload"] = json!(input);
        let pinned = host.ok(task);
        assert_eq!(pinned["channel"], channel);
        let request = host.dispatch_payload(execute(run), &pinned, input);
        let before = resource.writes.len();
        let receipt = if request["channel"] == "b" {
            resource.commit(&request)
        } else {
            json!({"effect":request["effect"],"outcome":"resource rejected input"})
        };
        assert_eq!(host.ok(receipt)["state"], "settled");
        let writes = resource.writes.len() - before;
        let observed = json!({"op":"observe","run":run,"completed":writes == 1,
            "invalid_attempts":1 - writes,"writes":writes,"authorized":true});
        host.ok(observed.clone());
        host.refuse(observed);
    }
    let evolve = json!({"op":"evolve","expected":0,"training":[2,3,4,5],
        "cases":[{"id":"first","runs":[6,7],"protected":true},
                 {"id":"second","runs":[8,9],"protected":false}]});
    let evaluation = host.ok(evolve.clone());
    assert_eq!(evaluation["activated"], true, "{evaluation}");
    assert_eq!(evaluation["baseline"]["completed"], 0);
    assert_eq!(evaluation["measured"]["completed"], 2);
    assert_eq!(evaluation["policy_generation"], 1);
    host.refuse(evolve);
    let selected = host.ok(begin(10, &["a", "b"]));
    assert_eq!(selected["channel"], "b");
    assert_eq!(selected["policy"], evaluation["candidate"]);
    host.ok(json!({"op":"yield","run":10}));
    let history = json!({"op":"history","round":1});
    let evidence = host.ok(history.clone());
    host.close();

    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    assert_eq!(
        host.ok(json!({"op":"catalog"}))["policy"],
        selected["policy"]
    );
    let rollback = host.ok(json!({"op":"rollback","expected":1,"policy":0}));
    assert_eq!(rollback["policy_generation"], 2);
    assert_eq!(rollback["policy"], 0);
    resource.settle(&mut host, resume(1), &old);
    resource.settle(&mut host, resume(10), &selected);
    assert_eq!(resource.writes.len(), 6);
    host.close();
    let mut host = Runtime::open(dir.path());
    host.ok(json!({"op":"load","plugin":version}));
    assert_eq!(host.ok(history), evidence);
    let fresh = host.ok(begin(11, &["a", "b"]));
    assert_eq!(fresh["policy"], 0);
    assert_eq!(fresh["channel"], "a");
    host.close();
}
