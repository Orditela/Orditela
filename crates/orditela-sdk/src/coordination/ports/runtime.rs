//! In-process coordination store backed by one rusqlite WAL database.
//!
//! Orditela uses a deliberately small workflow: one actor command moves from
//! `assigned` either to `finished` or to `failed`.  The store below implements
//! only the durable primitives that workflow needs — idempotent admission,
//! leased claims, fenced authorization, cancellation and exactly-once effect
//! receipts — directly in SQLite transactions.  Every lifecycle decision is
//! committed by the same database transaction that validates its fencing
//! token, claimant and lease, so there is no external coordinator process or
//! hand-written WAL interpretation in the durability path.
use super::{PREFIX, PROJECTION, RELEASE, WORKFLOW, database_id, error};
use crate::work::{digest, sha256};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RECEIPT_LIMIT: usize = 32 * 1024;
const MAX_ACTIVE_EFFECTS: i64 = 8;
static TEMP_STORE_ID: AtomicU64 = AtomicU64::new(0);

const SCHEMA: &str = "
CREATE TABLE strategy_meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT INTO strategy_meta(key, value) VALUES ('version', '1');
CREATE TABLE strategy_definitions(
  definition_id TEXT NOT NULL,
  revision_digest TEXT PRIMARY KEY,
  semantics_digest TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  workflow_json TEXT NOT NULL,
  asset_count INTEGER NOT NULL,
  imported_at INTEGER NOT NULL
);
CREATE TABLE strategy_bindings(
  revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest) ON DELETE CASCADE,
  slot_id TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  value_id TEXT NOT NULL,
  model TEXT NOT NULL,
  reasoning_effort TEXT NOT NULL,
  revision INTEGER NOT NULL,
  PRIMARY KEY(revision_digest, slot_id, ordinal)
);
CREATE TABLE strategy_authorizations(
  revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  semantics_digest TEXT NOT NULL,
  binding_digest TEXT NOT NULL,
  authorization_digest TEXT NOT NULL,
  active INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(revision_digest, revision)
);
CREATE TABLE strategy_runs(
  run_id TEXT PRIMARY KEY,
  revision_digest TEXT NOT NULL REFERENCES strategy_definitions(revision_digest),
  semantics_digest TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  request_digest TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  context_id TEXT NOT NULL,
  terminal INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE strategy_run_events(
  run_id TEXT NOT NULL REFERENCES strategy_runs(run_id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  event_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(run_id, sequence)
);
CREATE TABLE strategy_commands(
  command_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES strategy_runs(run_id) ON DELETE CASCADE,
  state_id TEXT NOT NULL,
  status TEXT NOT NULL,
  kind TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  attempt_token TEXT NOT NULL,
  command_json TEXT NOT NULL,
  lease_owner TEXT,
  lease_until INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE INDEX strategy_commands_run_status ON strategy_commands(run_id, status, lease_until);
CREATE TABLE strategy_command_receipts(
  run_id TEXT NOT NULL REFERENCES strategy_runs(run_id) ON DELETE CASCADE,
  command_id TEXT NOT NULL,
  attempt_token TEXT NOT NULL,
  receipt_json TEXT NOT NULL,
  PRIMARY KEY(run_id, command_id, attempt_token)
);
PRAGMA user_version=1;
";

fn sql<T>(result: Result<T, rusqlite::Error>, reason: &'static str) -> io::Result<T> {
    result.map_err(|_| error(reason))
}

fn now_ms() -> io::Result<i64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("clock_unavailable"))?;
    i64::try_from(now.as_millis()).map_err(|_| error("invalid_clock"))
}

fn required<'a>(value: &'a Value, key: &str) -> io::Result<&'a str> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| error("invalid_runtime_payload"))
}

fn connect(path: &Path) -> io::Result<Connection> {
    let connection = sql(
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ),
        "claim_database_unavailable",
    )?;
    sql(
        connection.busy_timeout(Duration::from_millis(5000)),
        "claim_database_unavailable",
    )?;
    sql(
        connection.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;"),
        "claim_database_unavailable",
    )?;
    Ok(connection)
}

fn validate_store(connection: &Connection) -> io::Result<()> {
    let version: i64 = sql(
        connection.query_row("PRAGMA user_version", [], |row| row.get(0)),
        "unsupported_claim_database",
    )?;
    let meta: String = sql(
        connection.query_row(
            "SELECT value FROM strategy_meta WHERE key='version'",
            [],
            |row| row.get(0),
        ),
        "unsupported_claim_database",
    )?;
    let journal: String = sql(
        connection.query_row("PRAGMA journal_mode", [], |row| row.get(0)),
        "claim_database_unavailable",
    )?;
    if version != 1 || meta != "1" || !journal.eq_ignore_ascii_case("wal") {
        return Err(error("unsupported_claim_database"));
    }
    Ok(())
}

pub(super) fn initialize_store(db: &Path) -> io::Result<()> {
    let existed_at_entry = db.try_exists()?;
    let dir = db.parent().ok_or_else(|| error("missing_state_dir"))?;
    // A sidecar without its main database is evidence from another store
    // generation, never reusable noise. Refuse to pair it with a fresh DB.
    for suffix in ["sqlite-wal", "sqlite-shm"] {
        if db.with_extension(suffix).try_exists()? {
            return Err(error("unsafe_claim_side_file"));
        }
    }
    let tmp = dir.join(format!(
        ".claims.sqlite.{}.{}.new",
        std::process::id(),
        TEMP_STORE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let cleanup = |tmp: &Path| {
        let _ = fs::remove_file(tmp);
        let _ = fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = fs::remove_file(format!("{}-shm", tmp.display()));
    };
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        options.create_new(true).write(true).open(&tmp)?;
        let mut connection = sql(
            Connection::open_with_flags(
                &tmp,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            ),
            "schema_rejected",
        )?;
        sql(connection.busy_timeout(Duration::ZERO), "schema_rejected")?;
        sql(
            connection.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;"),
            "schema_rejected",
        )?;
        let journal: String = sql(
            connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0)),
            "schema_rejected",
        )?;
        if !journal.eq_ignore_ascii_case("wal") {
            return Err(error("schema_rejected"));
        }
        {
            let transaction = sql(
                connection.transaction_with_behavior(TransactionBehavior::Immediate),
                "schema_rejected",
            )?;
            sql(transaction.execute_batch(SCHEMA), "schema_rejected")?;
            sql(transaction.commit(), "schema_rejected")?;
        }
        drop(connection);
        match fs::hard_link(&tmp, db) {
            Ok(()) => Ok(()),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    && !existed_at_entry
                    && db.is_file() =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    })();
    cleanup(&tmp);
    result.map_err(|_| error("schema_initialization_failed"))
}

fn load_snapshot(transaction: &Transaction<'_>, run_id: &str) -> io::Result<Value> {
    let encoded: Option<String> = sql(
        transaction
            .query_row(
                "SELECT snapshot_json FROM strategy_runs WHERE run_id=?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional(),
        "claim_database_unavailable",
    )?;
    let encoded = encoded.ok_or_else(|| error("strategy_run_not_found"))?;
    serde_json::from_str(&encoded).map_err(|_| error("claim_database_corrupt"))
}

fn save_snapshot(transaction: &Transaction<'_>, run_id: &str, snapshot: &Value) -> io::Result<()> {
    let terminal = matches!(
        snapshot["status"].as_str(),
        Some("completed" | "failed" | "cancelled")
    );
    sql(
        transaction.execute(
            "UPDATE strategy_runs SET snapshot_json=?2, terminal=?3, updated_at=?4 WHERE run_id=?1",
            params![
                run_id,
                serde_json::to_string(snapshot).map_err(|_| error("claim_database_corrupt"))?,
                i64::from(terminal),
                now_ms()?,
            ],
        ),
        "claim_database_unavailable",
    )?;
    Ok(())
}

fn save_command(transaction: &Transaction<'_>, run_id: &str, command: &Value) -> io::Result<()> {
    sql(
        transaction.execute(
            "UPDATE strategy_commands SET status=?3, command_json=?4, updated_at=?5
             WHERE command_id=?1 AND run_id=?2",
            params![
                required(command, "id")?,
                run_id,
                required(command, "status")?,
                serde_json::to_string(command).map_err(|_| error("claim_database_corrupt"))?,
                now_ms()?,
            ],
        ),
        "claim_database_unavailable",
    )?;
    Ok(())
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BindingWire {
    slot_id: String,
    ordinal: u64,
    value_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    reasoning_effort: String,
    revision: u64,
}

fn optional_u64(binding: &Value, key: &str, default: u64) -> io::Result<u64> {
    if binding[key].is_null() {
        Ok(default)
    } else {
        binding[key]
            .as_u64()
            .ok_or_else(|| error("invalid_runtime_payload"))
    }
}

fn canonical_binding(binding: &Value) -> io::Result<BindingWire> {
    Ok(BindingWire {
        slot_id: required(binding, "slotId")?.to_owned(),
        ordinal: optional_u64(binding, "ordinal", 0)?,
        value_id: required(binding, "valueId")?.to_owned(),
        model: binding["model"].as_str().unwrap_or_default().to_owned(),
        reasoning_effort: binding["reasoningEffort"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        revision: optional_u64(binding, "revision", 1)?,
    })
}

fn canonical_bindings(bindings: &Value) -> io::Result<Vec<BindingWire>> {
    bindings
        .as_array()
        .ok_or_else(|| error("invalid_runtime_payload"))?
        .iter()
        .map(canonical_binding)
        .collect()
}

fn binding_digest(bindings: &Value) -> io::Result<String> {
    let mut bindings = canonical_bindings(bindings)?;
    bindings.sort_by(|left, right| {
        left.slot_id
            .cmp(&right.slot_id)
            .then(left.ordinal.cmp(&right.ordinal))
    });
    // This byte contract is part of the persisted authorization identity:
    // serde struct field order is significant and intentionally preserved.
    Ok(digest(&bindings))
}

// The persisted M1-a authorization domain separator is retained so existing
// grants remain verifiable; it does not imply an external runtime.
fn authorization_digest(
    revision: &str,
    semantics: &str,
    bindings: &str,
    authorization_revision: u64,
) -> String {
    sha256(
        format!(
            "acativa.strategy-authorization.v1\0{revision}\0{semantics}\0{bindings}\0{authorization_revision}"
        )
        .as_bytes(),
    )
}

fn terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled")
}

fn bump_sequence(snapshot: &mut Value) {
    let sequence = snapshot["sequence"].as_u64().unwrap_or_default() + 1;
    snapshot["sequence"] = json!(sequence);
}

fn command_object<'a>(snapshot: &'a mut Value, command_id: &str) -> io::Result<&'a mut Value> {
    snapshot["commands"]
        .as_object_mut()
        .and_then(|commands| commands.get_mut(command_id))
        .ok_or_else(|| error("strategy_callback_stale"))
}

fn finish_actor_state(snapshot: &mut Value, command: &Value, target: &str, success: bool) {
    let state = command["stateId"].as_str().unwrap_or("assigned").to_owned();
    if let Some(active) = snapshot["activeStates"].as_array_mut() {
        active.retain(|current| current != &state);
    }
    if success {
        let completed = json!(state);
        if snapshot["completedStates"]
            .as_array()
            .is_some_and(|states| !states.contains(&completed))
        {
            snapshot["completedStates"]
                .as_array_mut()
                .expect("completedStates array")
                .push(completed);
        }
        if snapshot["completedStates"]
            .as_array()
            .is_some_and(|states| !states.iter().any(|current| current == target))
        {
            snapshot["completedStates"]
                .as_array_mut()
                .expect("completedStates array")
                .push(json!(target));
        }
    }
    snapshot["stateVisits"][target] = json!(1);
}

fn apply_event(snapshot: &mut Value, event: &Value) -> io::Result<bool> {
    match required(event, "type")? {
        "command-started" => {
            let command_id = required(event, "command_id")?;
            let token = required(event, "attempt_token")?;
            let status = snapshot["commands"][command_id]["status"]
                .as_str()
                .ok_or_else(|| error("strategy_callback_stale"))?
                .to_owned();
            if snapshot["commands"][command_id]["attemptToken"] != token {
                return Err(error("strategy_callback_stale"));
            }
            match status.as_str() {
                "claimed" => {
                    command_object(snapshot, command_id)?["status"] = json!("running");
                    bump_sequence(snapshot);
                    Ok(true)
                }
                "running" => Ok(false),
                _ => Err(error("strategy_callback_stale")),
            }
        }
        "command-succeeded" => {
            let command_id = required(event, "command_id")?;
            let token = required(event, "attempt_token")?;
            let output = event["output"].clone();
            let before = snapshot["commands"][command_id].clone();
            if before["attemptToken"] != token {
                return Err(error("strategy_callback_stale"));
            }
            match before["status"].as_str() {
                Some("running") => {
                    let output_digest = digest(&output);
                    {
                        let command = command_object(snapshot, command_id)?;
                        command["status"] = json!("succeeded");
                        command["outputDigest"] = json!(output_digest);
                    }
                    finish_actor_state(snapshot, &before, "finished", true);
                    snapshot["status"] = json!("completed");
                    bump_sequence(snapshot);
                    Ok(true)
                }
                Some("succeeded") if before["outputDigest"] == digest(&output) => Ok(false),
                _ => Err(error("strategy_callback_conflict")),
            }
        }
        "command-failed" => {
            let command_id = required(event, "command_id")?;
            let token = required(event, "attempt_token")?;
            let class = required(event, "class")?;
            let code = required(event, "code")?;
            let before = snapshot["commands"][command_id].clone();
            if before["attemptToken"] != token {
                return Err(error("strategy_callback_stale"));
            }
            match before["status"].as_str() {
                Some("running") => {
                    {
                        let command = command_object(snapshot, command_id)?;
                        command["status"] = json!("failed");
                        command["failureClass"] = json!(class);
                        command["failureCode"] = json!(code);
                    }
                    finish_actor_state(snapshot, &before, "failed", false);
                    snapshot["status"] = json!("failed");
                    bump_sequence(snapshot);
                    Ok(true)
                }
                Some("failed")
                    if before["failureClass"] == class && before["failureCode"] == code =>
                {
                    Ok(false)
                }
                _ => Err(error("strategy_callback_conflict")),
            }
        }
        "cancel-requested" => {
            if terminal(snapshot["status"].as_str().unwrap_or_default())
                || snapshot["cancelRequested"] == true
            {
                return Ok(false);
            }
            let Some((command_id, command)) = snapshot["commands"]
                .as_object()
                .and_then(|commands| commands.iter().next())
                .map(|(id, command)| (id.clone(), command.clone()))
            else {
                return Err(error("strategy_callback_stale"));
            };
            snapshot["cancelRequested"] = json!(true);
            match command["status"].as_str() {
                Some("pending" | "claimed") => {
                    command_object(snapshot, &command_id)?["status"] = json!("cancelled");
                    snapshot["status"] = json!("cancelled");
                }
                Some("running") => {
                    command_object(snapshot, &command_id)?["status"] = json!("cancel-requested");
                    snapshot["status"] = json!("cancel-requested");
                }
                _ => return Err(error("strategy_callback_conflict")),
            }
            bump_sequence(snapshot);
            Ok(true)
        }
        "cancellation-acknowledged" => {
            let command_id = required(event, "command_id")?;
            let token = required(event, "attempt_token")?;
            let before = snapshot["commands"][command_id].clone();
            if before["attemptToken"] != token {
                return Err(error("strategy_callback_stale"));
            }
            match before["status"].as_str() {
                Some("cancel-requested") => {
                    command_object(snapshot, command_id)?["status"] = json!("cancelled");
                    snapshot["status"] = json!("cancelled");
                    bump_sequence(snapshot);
                    Ok(true)
                }
                Some("cancelled") => Ok(false),
                _ => Err(error("strategy_callback_conflict")),
            }
        }
        _ => Err(error("invalid_runtime_payload")),
    }
}

fn validate_simple_workflow(workflow: &Value, identity: &str) -> io::Result<()> {
    let valid = workflow["schema"] == WORKFLOW
        && workflow["metadata"]["id"] == format!("{PREFIX}{identity}")
        && workflow["initial"] == "assigned"
        && workflow["actorSlots"].as_array().is_some_and(|slots| {
            slots.len() == 1 && slots[0]["id"] == "worker" && slots[0]["kind"] == "actor"
        })
        && workflow["states"].as_array().is_some_and(|states| {
            states.len() == 3
                && states.iter().any(|state| {
                    state["id"] == "assigned"
                        && state["kind"] == "actor"
                        && state["binding"] == "worker"
                })
                && states
                    .iter()
                    .any(|state| state["id"] == "finished" && state["kind"] == "succeed")
                && states
                    .iter()
                    .any(|state| state["id"] == "failed" && state["kind"] == "fail")
        })
        && workflow["transitions"]
            .as_array()
            .is_some_and(|transitions| {
                transitions.len() == 2
                    && transitions.iter().any(|transition| {
                        transition["from"] == "assigned"
                            && transition["to"] == "finished"
                            && transition["event"] == "success"
                    })
                    && transitions.iter().any(|transition| {
                        transition["from"] == "assigned"
                            && transition["to"] == "failed"
                            && transition["event"] == "failure"
                    })
            });
    if valid {
        Ok(())
    } else {
        Err(error("graph_identity_rejected"))
    }
}

fn initial_snapshot(
    run_id: &str,
    revision: &str,
    semantics: &str,
    input: &Value,
    context: &str,
    run_binding: &Value,
) -> (Value, Value) {
    let input_digest = digest(input);
    let command_id = format!(
        "command:{}",
        digest(&(
            "command",
            run_id,
            "assigned",
            1_u64,
            "worker",
            &input_digest
        ))
    );
    let attempt_token = format!(
        "attempt:{}",
        digest(&("attempt", run_id, &command_id, 1_u64))
    );
    let command = json!({
        "attempt": 1,
        "attemptToken": attempt_token,
        "bindingId": "worker",
        "bindingOrdinal": 0,
        "id": command_id,
        "input": input,
        "inputDigest": input_digest,
        "kind": "actor",
        "sessionPolicy": "new",
        "stateId": "assigned",
        "stateVisit": 1,
        "status": "pending",
    });
    let binding_key = "assigned\u{0}1";
    let lineage_key = "assigned\u{0}1\u{0}worker";
    let snapshot = json!({
        "activeStates": ["assigned"],
        "actorSessions": {},
        "attemptLineage": {lineage_key: 1},
        "bindings": {binding_key: {
            "inputAdapterVersion": 1,
            "nodeId": "assigned",
            "nodeVisit": 1,
            "runId": run_id,
            "shared": [
                {"resourceId":"context","revision":0},
                {"resourceId":"worksets","revision":0}
            ]
        }},
        "cancelRequested": false,
        "commands": {required(&command, "id").expect("generated command id"): command},
        "completedStates": [],
        "contextId": context,
        "definitionDigest": revision,
        "input": input,
        "inputPlan": {
            "inputAdapterVersion": 1,
            "resources": [
                {"id":"context","merge":"key-union"},
                {"id":"worksets","merge":"key-union"}
            ]
        },
        "joinArrivals": {},
        "runBinding": run_binding,
        "runId": run_id,
        "semanticsDigest": semantics,
        "sequence": 1,
        "slotCandidateCounts": {"worker": 1},
        "slotOrdinals": {},
        "stateVisits": {"assigned": 1},
        "status": "running",
    });
    let command =
        snapshot["commands"][command["id"].as_str().expect("generated command id")].clone();
    (snapshot, command)
}

fn persist_event(
    transaction: &Transaction<'_>,
    run_id: &str,
    sequence: u64,
    event: &Value,
) -> io::Result<()> {
    sql(
        transaction.execute(
            "INSERT INTO strategy_run_events(run_id, sequence, event_type, event_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run_id,
                sequence as i64,
                event["type"].as_str().unwrap_or("unknown"),
                serde_json::to_string(event).map_err(|_| error("invalid_runtime_payload"))?,
                now_ms()?,
            ],
        ),
        "claim_database_unavailable",
    )?;
    Ok(())
}

pub(super) struct Runtime {
    path: PathBuf,
    pub(super) database: Option<String>,
}

impl Runtime {
    pub(super) fn open(path: PathBuf, database: String) -> io::Result<Self> {
        {
            let connection = connect(&path)?;
            validate_store(&connection)?;
        }
        Ok(Self {
            path,
            database: Some(database),
        })
    }

    fn connection(&self) -> io::Result<Connection> {
        if database_id(&self.path)? != self.database.as_deref().unwrap_or_default() {
            return Err(error("claim_database_changed"));
        }
        connect(&self.path)
    }

    pub(super) fn call(&mut self, operation: &str, payload: Value) -> io::Result<Value> {
        match operation {
            "describe" => Ok(json!({
                "protocol": "acativa.runtime.v1",
                "version": RELEASE,
                "workflowSchema": WORKFLOW,
                "projectionSchema": PROJECTION,
                "operations": ["describe","admit","snapshot","lookup","definition","claim","event","complete","receipt","authorize"],
            })),
            "lookup" => self.lookup(&payload),
            "snapshot" => self.snapshot(&payload),
            "definition" => self.definition(&payload),
            "admit" => self.admit(&payload),
            "claim" => self.claim(&payload),
            "event" => self.event(&payload, false),
            "complete" => self.event(&payload, true),
            "receipt" => self.receipt(&payload),
            "authorize" => self.authorize(&payload),
            _ => Err(error("unsupported_runtime_operation")),
        }
    }

    fn lookup(&self, payload: &Value) -> io::Result<Value> {
        let key = required(payload, "idempotencyKey")?;
        let connection = self.connection()?;
        let found: Option<String> = sql(
            connection
                .query_row(
                    "SELECT run_id FROM strategy_runs WHERE idempotency_key=?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        Ok(found.map_or(Value::Null, |run| json!(run)))
    }

    fn snapshot(&self, payload: &Value) -> io::Result<Value> {
        let run = required(payload, "runId")?;
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Deferred),
            "claim_database_unavailable",
        )?;
        let snapshot = load_snapshot(&transaction, run)?;
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(snapshot)
    }

    fn definition(&self, payload: &Value) -> io::Result<Value> {
        let revision = required(payload, "revisionDigest")?;
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Deferred),
            "claim_database_unavailable",
        )?;
        let row: Option<(String, String, String, String, String, i64)> = sql(
            transaction.query_row(
                "SELECT definition_id, semantics_digest, name, version, workflow_json, imported_at
                 FROM strategy_definitions WHERE revision_digest=?1",
                params![revision],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
            ).optional(),
            "claim_database_unavailable",
        )?;
        let (definition_id, semantics, name, version, workflow_json, imported_at) =
            row.ok_or_else(|| error("strategy_definition_not_found"))?;
        let mut statement = sql(
            transaction.prepare(
                "SELECT slot_id, ordinal, value_id, model, reasoning_effort, revision
                 FROM strategy_bindings WHERE revision_digest=?1 ORDER BY slot_id, ordinal",
            ),
            "claim_database_unavailable",
        )?;
        let bindings = sql(
            statement
                .query_map(params![revision], |row| {
                    Ok({
                        let mut binding = json!({
                            "slotId": row.get::<_, String>(0)?,
                            "ordinal": row.get::<_, i64>(1)?,
                            "valueId": row.get::<_, String>(2)?,
                            "revision": row.get::<_, i64>(5)?,
                        });
                        let model = row.get::<_, String>(3)?;
                        if !model.is_empty() {
                            binding["model"] = json!(model);
                        }
                        let reasoning = row.get::<_, String>(4)?;
                        if !reasoning.is_empty() {
                            binding["reasoningEffort"] = json!(reasoning);
                        }
                        binding
                    })
                })
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>()),
            "claim_database_unavailable",
        )?;
        drop(statement);
        let authorization: Option<(i64, String, String, String, i64)> = sql(
            transaction.query_row(
                "SELECT revision, semantics_digest, binding_digest, authorization_digest, active
                 FROM strategy_authorizations WHERE revision_digest=?1 ORDER BY revision DESC LIMIT 1",
                params![revision],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            ).optional(),
            "claim_database_unavailable",
        )?;
        let active = authorization.as_ref().is_some_and(|grant| grant.4 != 0);
        let mut result = json!({
            "definitionId": definition_id,
            "revisionDigest": revision,
            "semanticsDigest": semantics,
            "name": name,
            "version": version,
            "importedAtUnixMs": imported_at,
            "authorized": active,
            "workflow": serde_json::from_str::<Value>(&workflow_json)
                .map_err(|_| error("claim_database_corrupt"))?,
            "assetCount": 0,
            "bindings": bindings,
        });
        if let Some((revision_number, semantics, binding, authorization, active)) = authorization
            && active != 0
        {
            result["authorization"] = json!({
                "definitionDigest": revision,
                "semanticsDigest": semantics,
                "bindingDigest": binding,
                "authorizationDigest": authorization,
                "revision": revision_number,
                "active": true,
            });
        }
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(result)
    }

    fn admit(&self, payload: &Value) -> io::Result<Value> {
        let revision = required(payload, "revisionDigest")?;
        let semantics = required(payload, "semanticsDigest")?;
        let identity = required(payload, "idempotencyKey")?;
        let context = required(payload, "contextId")?;
        let workflow = &payload["workflow"];
        let bindings = &payload["bindings"];
        let input = &payload["input"];
        let run_binding = &payload["runBinding"];
        if input.is_null() || !bindings.is_array() {
            return Err(error("invalid_runtime_payload"));
        }
        validate_simple_workflow(workflow, identity)?;
        let binding_values = bindings
            .as_array()
            .ok_or_else(|| error("invalid_runtime_payload"))?;
        if binding_values.len() != 1
            || binding_values[0]["slotId"] != "worker"
            || binding_values[0]["valueId"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            return Err(error("strategy_binding_incomplete"));
        }
        let workflow_json =
            serde_json::to_string(workflow).map_err(|_| error("invalid_runtime_payload"))?;
        let request_digest = digest(&(revision, input, context, run_binding));
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
            "claim_database_unavailable",
        )?;
        let existing: Option<(String, String)> = sql(
            transaction
                .query_row(
                    "SELECT run_id, request_digest FROM strategy_runs WHERE idempotency_key=?1",
                    params![identity],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        if let Some((run_id, existing_digest)) = existing {
            if existing_digest != request_digest {
                return Err(error("strategy_idempotency_conflict"));
            }
            let snapshot = load_snapshot(&transaction, &run_id)?;
            sql(transaction.commit(), "claim_database_unavailable")?;
            return Ok(json!({"created": false, "snapshot": snapshot}));
        }

        let metadata_id = required(&workflow["metadata"], "id")?;
        let name = required(&workflow["metadata"], "name")?;
        let version = required(&workflow["metadata"], "version")?;
        let now = now_ms()?;
        sql(
            transaction.execute(
                "INSERT INTO strategy_definitions(
                   definition_id, revision_digest, semantics_digest, name, version,
                   workflow_json, asset_count, imported_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)
                 ON CONFLICT(revision_digest) DO NOTHING",
                params![
                    metadata_id,
                    revision,
                    semantics,
                    name,
                    version,
                    workflow_json,
                    now
                ],
            ),
            "claim_database_unavailable",
        )?;
        let stored: (String, String, String) = sql(
            transaction.query_row(
                "SELECT definition_id, semantics_digest, workflow_json FROM strategy_definitions WHERE revision_digest=?1",
                params![revision],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ),
            "strategy_revision_conflict",
        )?;
        if stored
            != (
                metadata_id.to_owned(),
                semantics.to_owned(),
                workflow_json.clone(),
            )
        {
            return Err(error("strategy_revision_conflict"));
        }
        for binding in binding_values {
            sql(
                transaction.execute(
                    "INSERT OR IGNORE INTO strategy_bindings(
                       revision_digest, slot_id, ordinal, value_id, model,
                       reasoning_effort, revision
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    params![
                        revision,
                        required(binding, "slotId")?,
                        binding["ordinal"].as_i64().unwrap_or_default(),
                        required(binding, "valueId")?,
                        binding["model"].as_str().unwrap_or_default(),
                        binding["reasoningEffort"].as_str().unwrap_or_default(),
                    ],
                ),
                "claim_database_unavailable",
            )?;
        }
        let binding_count: i64 = sql(
            transaction.query_row(
                "SELECT COUNT(*) FROM strategy_bindings WHERE revision_digest=?1",
                params![revision],
                |row| row.get(0),
            ),
            "claim_database_unavailable",
        )?;
        if binding_count != 1 {
            return Err(error("strategy_revision_conflict"));
        }
        let stored_binding: (String, i64, String, String, String, i64) = sql(
            transaction.query_row(
                "SELECT slot_id, ordinal, value_id, model, reasoning_effort, revision
                 FROM strategy_bindings WHERE revision_digest=?1 ORDER BY slot_id, ordinal",
                params![revision],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            ),
            "strategy_revision_conflict",
        )?;
        let expected_binding = canonical_binding(&binding_values[0])?;
        if stored_binding
            != (
                expected_binding.slot_id.clone(),
                expected_binding.ordinal as i64,
                expected_binding.value_id.clone(),
                expected_binding.model.clone(),
                expected_binding.reasoning_effort.clone(),
                expected_binding.revision as i64,
            )
        {
            return Err(error("strategy_revision_conflict"));
        }
        let bound_digest = binding_digest(bindings)?;
        let grant_digest = authorization_digest(revision, semantics, &bound_digest, 1);
        sql(
            transaction.execute(
                "INSERT OR IGNORE INTO strategy_authorizations(
                   revision_digest, revision, semantics_digest, binding_digest,
                   authorization_digest, active, created_at
                 ) VALUES (?1, 1, ?2, ?3, ?4, 1, ?5)",
                params![revision, semantics, bound_digest, grant_digest, now],
            ),
            "claim_database_unavailable",
        )?;
        let stored_grant: (String, String, String, i64) = sql(
            transaction.query_row(
                "SELECT semantics_digest, binding_digest, authorization_digest, active
                 FROM strategy_authorizations WHERE revision_digest=?1 AND revision=1",
                params![revision],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ),
            "strategy_revision_conflict",
        )?;
        if stored_grant != (semantics.to_owned(), bound_digest, grant_digest, 1) {
            return Err(error("strategy_revision_conflict"));
        }

        let run_id = format!("run-{}", uuid::Uuid::new_v4());
        let (snapshot, command) =
            initial_snapshot(&run_id, revision, semantics, input, context, run_binding);
        sql(
            transaction.execute(
                "INSERT INTO strategy_runs(
                   run_id, revision_digest, semantics_digest, idempotency_key,
                   request_digest, snapshot_json, context_id, terminal,
                   created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?8)",
                params![
                    run_id,
                    revision,
                    semantics,
                    identity,
                    request_digest,
                    serde_json::to_string(&snapshot)
                        .map_err(|_| error("claim_database_corrupt"))?,
                    context,
                    now,
                ],
            ),
            "claim_database_unavailable",
        )?;
        sql(
            transaction.execute(
                "INSERT INTO strategy_commands(
                   command_id, run_id, state_id, status, kind, attempt, attempt_token,
                   command_json, lease_owner, lease_until, updated_at
                 ) VALUES (?1, ?2, 'assigned', 'pending', 'actor', 1, ?3, ?4, NULL, NULL, ?5)",
                params![
                    required(&command, "id")?,
                    run_id,
                    required(&command, "attemptToken")?,
                    serde_json::to_string(&command).map_err(|_| error("claim_database_corrupt"))?,
                    now,
                ],
            ),
            "claim_database_unavailable",
        )?;
        persist_event(
            &transaction,
            &run_id,
            1,
            &json!({"type":"start","input":input}),
        )?;
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(json!({"created": true, "snapshot": snapshot}))
    }

    fn claim(&self, payload: &Value) -> io::Result<Value> {
        let run_id = required(payload, "runId")?;
        let claimant = required(payload, "claimant")?;
        let lease_until = payload["leaseUntilUnixMs"]
            .as_i64()
            .ok_or_else(|| error("invalid_runtime_payload"))?;
        let now = now_ms()?;
        if lease_until <= now {
            return Err(error("strategy_lease_invalid"));
        }
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
            "claim_database_unavailable",
        )?;
        let active: i64 = sql(
            transaction.query_row(
                "SELECT COUNT(*) FROM strategy_commands
                 WHERE status IN ('claimed', 'running') AND lease_until>?1",
                params![now],
                |row| row.get(0),
            ),
            "claim_database_unavailable",
        )?;
        if active >= MAX_ACTIVE_EFFECTS {
            sql(transaction.commit(), "claim_database_unavailable")?;
            return Ok(Value::Null);
        }
        let mut snapshot = load_snapshot(&transaction, run_id)?;
        if !matches!(
            snapshot["status"].as_str(),
            Some("running" | "waiting" | "retryable")
        ) {
            sql(transaction.commit(), "claim_database_unavailable")?;
            return Ok(Value::Null);
        }
        let run_active: i64 = sql(
            transaction.query_row(
                "SELECT COUNT(*) FROM strategy_commands
                 WHERE run_id=?1 AND status IN ('claimed', 'running') AND lease_until>?2",
                params![run_id, now],
                |row| row.get(0),
            ),
            "claim_database_unavailable",
        )?;
        if run_active != 0 {
            sql(transaction.commit(), "claim_database_unavailable")?;
            return Ok(Value::Null);
        }
        let pending: Option<String> = sql(
            transaction
                .query_row(
                    "SELECT command_id FROM strategy_commands
                 WHERE run_id=?1 AND status='pending' AND kind='actor'
                 ORDER BY command_id ASC LIMIT 1",
                    params![run_id],
                    |row| row.get(0),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        let Some(command_id) = pending else {
            sql(transaction.commit(), "claim_database_unavailable")?;
            return Ok(Value::Null);
        };
        if snapshot["commands"][&command_id]["status"] != "pending" {
            return Err(error("strategy_recovery_state_conflict"));
        }
        command_object(&mut snapshot, &command_id)?["status"] = json!("claimed");
        bump_sequence(&mut snapshot);
        save_snapshot(&transaction, run_id, &snapshot)?;
        let claimed = snapshot["commands"][&command_id].clone();
        sql(
            transaction.execute(
                "UPDATE strategy_commands SET status='claimed', lease_owner=?3,
                 lease_until=?4, command_json=?5, updated_at=?6
                 WHERE command_id=?1 AND run_id=?2 AND status='pending'",
                params![
                    command_id,
                    run_id,
                    claimant,
                    lease_until,
                    serde_json::to_string(&claimed).map_err(|_| error("claim_database_corrupt"))?,
                    now,
                ],
            ),
            "claim_database_unavailable",
        )?;
        persist_event(
            &transaction,
            run_id,
            snapshot["sequence"].as_u64().unwrap_or_default(),
            &json!({"type":"command-claimed","command_id":command_id,"attempt_token":claimed["attemptToken"]}),
        )?;
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(claimed)
    }

    fn authenticate_command(
        transaction: &Transaction<'_>,
        run_id: &str,
        event: &Value,
        claimant: &str,
    ) -> io::Result<()> {
        let (command_id, token) = match required(event, "type")? {
            "command-started"
            | "command-succeeded"
            | "command-failed"
            | "cancellation-acknowledged" => (
                required(event, "command_id")?,
                Some(required(event, "attempt_token")?),
            ),
            _ => return Ok(()),
        };
        let lease: Option<(String, Option<String>, Option<i64>)> = sql(
            transaction
                .query_row(
                    "SELECT attempt_token, lease_owner, lease_until FROM strategy_commands
                 WHERE command_id=?1 AND run_id=?2",
                    params![command_id, run_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        if let Some((persisted, owner, until)) = lease {
            if Some(persisted.as_str()) != token {
                return Err(error("strategy_callback_stale"));
            }
            if let (Some(owner), Some(until)) = (owner, until)
                && until > now_ms()?
                && owner != claimant
            {
                return Err(error("strategy_lease_lost"));
            }
        }
        Ok(())
    }

    fn event(&self, payload: &Value, complete: bool) -> io::Result<Value> {
        let run_id = required(payload, "runId")?;
        let claimant = required(payload, "claimant")?;
        let event = &payload["event"];
        if !event.is_object() {
            return Err(error("invalid_runtime_payload"));
        }
        let receipt = if complete {
            if !matches!(
                event["type"].as_str(),
                Some("command-succeeded" | "command-failed" | "cancellation-acknowledged")
            ) {
                return Err(error("strategy_receipt_event_invalid"));
            }
            let receipt = payload["receipt"].clone();
            if receipt.is_null() {
                return Err(error("invalid_runtime_payload"));
            }
            let encoded =
                serde_json::to_string(&receipt).map_err(|_| error("invalid_runtime_payload"))?;
            if encoded.len() > RECEIPT_LIMIT {
                return Err(error("strategy_receipt_too_large"));
            }
            Some((receipt, encoded))
        } else {
            None
        };
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
            "claim_database_unavailable",
        )?;
        Self::authenticate_command(&transaction, run_id, event, claimant)?;
        let mut snapshot = load_snapshot(&transaction, run_id)?;
        let applied = apply_event(&mut snapshot, event)?;
        if applied {
            save_snapshot(&transaction, run_id, &snapshot)?;
            if let Some(command_id) = event["command_id"].as_str() {
                save_command(&transaction, run_id, &snapshot["commands"][command_id])?;
            }
            persist_event(
                &transaction,
                run_id,
                snapshot["sequence"].as_u64().unwrap_or_default(),
                event,
            )?;
        }
        if let Some((receipt, encoded)) = receipt {
            let command_id = required(event, "command_id")?;
            let token = required(event, "attempt_token")?;
            let completed = &snapshot["commands"][command_id];
            if completed["attemptToken"] != token
                || matches!(
                    completed["status"].as_str(),
                    Some("pending" | "claimed" | "running")
                )
            {
                return Err(error("strategy_receipt_event_invalid"));
            }
            let mut inserted = 0;
            if applied {
                inserted = sql(
                    transaction.execute(
                        "INSERT INTO strategy_command_receipts(run_id, command_id, attempt_token, receipt_json)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(run_id, command_id, attempt_token) DO NOTHING",
                        params![run_id, command_id, token, encoded],
                    ),
                    "claim_database_unavailable",
                )?;
            }
            if inserted == 0 {
                let existing: Option<String> = sql(
                    transaction
                        .query_row(
                            "SELECT receipt_json FROM strategy_command_receipts
                         WHERE run_id=?1 AND command_id=?2 AND attempt_token=?3",
                            params![run_id, command_id, token],
                            |row| row.get(0),
                        )
                        .optional(),
                    "claim_database_unavailable",
                )?;
                let existing: Value = serde_json::from_str(
                    &existing.ok_or_else(|| error("strategy_receipt_missing"))?,
                )
                .map_err(|_| error("claim_database_corrupt"))?;
                if existing != receipt {
                    return Err(error("strategy_receipt_conflict"));
                }
            }
        }
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(snapshot)
    }

    fn receipt(&self, payload: &Value) -> io::Result<Value> {
        let run_id = required(payload, "runId")?;
        let command_id = required(payload, "commandId")?;
        let token = required(payload, "attemptToken")?;
        let connection = self.connection()?;
        let receipt: Option<String> = sql(
            connection
                .query_row(
                    "SELECT receipt_json FROM strategy_command_receipts
                 WHERE run_id=?1 AND command_id=?2 AND attempt_token=?3",
                    params![run_id, command_id, token],
                    |row| row.get(0),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        receipt
            .map(|encoded| {
                serde_json::from_str(&encoded).map_err(|_| error("claim_database_corrupt"))
            })
            .transpose()
            .map(|value| value.unwrap_or(Value::Null))
    }

    fn authorize(&self, payload: &Value) -> io::Result<Value> {
        let run_id = required(payload, "runId")?;
        let command_id = required(payload, "commandId")?;
        let token = required(payload, "attemptToken")?;
        let expected = required(payload, "expectedAuthorizationDigest")?;
        let claimant = required(payload, "claimant")?;
        let until = payload["leaseUntilUnixMs"]
            .as_i64()
            .ok_or_else(|| error("invalid_runtime_payload"))?;
        let now = now_ms()?;
        if until <= now {
            return Err(error("strategy_lease_invalid"));
        }
        let mut connection = self.connection()?;
        let transaction = sql(
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
            "claim_database_unavailable",
        )?;
        let lease: Option<(String, String, Option<String>, Option<i64>)> = sql(
            transaction
                .query_row(
                    "SELECT status, attempt_token, lease_owner, lease_until
                 FROM strategy_commands WHERE command_id=?1 AND run_id=?2",
                    params![command_id, run_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        let valid_lease = lease.is_some_and(|(status, persisted, owner, lease_until)| {
            status == "running"
                && persisted == token
                && owner.as_deref() == Some(claimant)
                && lease_until.is_some_and(|deadline| deadline > now)
        });
        if !valid_lease {
            return Err(error("strategy_lease_lost"));
        }
        let snapshot = load_snapshot(&transaction, run_id)?;
        let command = &snapshot["commands"][command_id];
        if command["status"] != "running" || command["attemptToken"] != token {
            return Err(error("strategy_callback_stale"));
        }
        let revision = required(&snapshot, "definitionDigest")?;
        let semantics: String = sql(
            transaction.query_row(
                "SELECT semantics_digest FROM strategy_definitions WHERE revision_digest=?1",
                params![revision],
                |row| row.get(0),
            ),
            "strategy_definition_not_found",
        )?;
        if semantics != snapshot["semanticsDigest"].as_str().unwrap_or_default() {
            return Err(error("strategy_authorization_stale"));
        }
        let mut statement = sql(
            transaction.prepare(
                "SELECT slot_id, ordinal, value_id, model, reasoning_effort, revision
                 FROM strategy_bindings WHERE revision_digest=?1 ORDER BY slot_id, ordinal",
            ),
            "claim_database_unavailable",
        )?;
        let bindings = sql(
            statement
                .query_map(params![revision], |row| {
                    Ok({
                        let mut binding = json!({
                            "slotId": row.get::<_, String>(0)?,
                            "ordinal": row.get::<_, i64>(1)?,
                            "valueId": row.get::<_, String>(2)?,
                            "revision": row.get::<_, i64>(5)?,
                        });
                        let model = row.get::<_, String>(3)?;
                        if !model.is_empty() {
                            binding["model"] = json!(model);
                        }
                        let reasoning = row.get::<_, String>(4)?;
                        if !reasoning.is_empty() {
                            binding["reasoningEffort"] = json!(reasoning);
                        }
                        binding
                    })
                })
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>()),
            "claim_database_unavailable",
        )?;
        drop(statement);
        let authorization: Option<(i64, String, String, String)> = sql(
            transaction
                .query_row(
                    "SELECT active, semantics_digest, binding_digest, authorization_digest
                 FROM strategy_authorizations WHERE revision_digest=?1
                 ORDER BY revision DESC LIMIT 1",
                    params![revision],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional(),
            "claim_database_unavailable",
        )?;
        let Some((active, persisted_semantics, persisted_binding, persisted_authorization)) =
            authorization
        else {
            return Err(error("strategy_authorization_stale"));
        };
        if active == 0
            || persisted_semantics != snapshot["semanticsDigest"].as_str().unwrap_or_default()
            || persisted_authorization != expected
            || persisted_binding != binding_digest(&json!(bindings))?
        {
            return Err(error("strategy_authorization_stale"));
        }
        let renewed = sql(
            transaction.execute(
                "UPDATE strategy_commands SET lease_until=?4, updated_at=?5
                 WHERE command_id=?1 AND run_id=?2 AND lease_owner=?3
                   AND status='running' AND lease_until>?5",
                params![command_id, run_id, claimant, until, now],
            ),
            "claim_database_unavailable",
        )?;
        if renewed != 1 {
            return Err(error("strategy_lease_lost"));
        }
        sql(transaction.commit(), "claim_database_unavailable")?;
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_and_authorization_digests_keep_the_persisted_wire_contract() {
        let owner = "y".repeat(64);
        let bindings = json!([{"slotId":"worker","valueId":owner,"revision":1}]);
        let binding = binding_digest(&bindings).unwrap();
        assert_eq!(
            binding,
            "f6169421023e2d2092336f93665b4409a6ec146a6b30be2171bfd144c8a23e61"
        );
        assert_eq!(
            authorization_digest(&"1".repeat(64), &"2".repeat(64), &binding, 1),
            "b6ec178d8ef008a600d3675f5c684bb306532bb8e65e9e8ffbe6b1c3786c9fda"
        );
    }
}
