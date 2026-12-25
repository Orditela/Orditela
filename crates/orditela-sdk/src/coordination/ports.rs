//! Private pipes to the installed Acativa and AgentOps runtimes.
use super::digest;
use serde::Serialize;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "acativa.runtime.v1";
const WORKFLOW: &str = "acativa.workflow.v1";
const PROJECTION: &str = "acativa.strategy-state.v1";
const PREFIX: &str = "work-";
// An ownership lease, renewed while running, never a time limit on useful work.
const LEASE_MS: u64 = 120_000;
pub mod authority;
pub mod resource;
const RELEASE: &str = "0.3.0";

fn error(reason: &'static str) -> io::Error {
    io::Error::other(reason)
}

fn binary(name: &str) -> io::Result<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| error("coordination_runtime_unavailable"))
}

struct Pipe {
    child: Child,
    reader: BufReader<ChildStdout>,
    seq: u64,
    database: Option<String>,
}

impl Pipe {
    fn open(command: &mut Command) -> io::Result<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| error("runtime_spawn_failed"))?;
        let reader = BufReader::new(child.stdout.take().ok_or_else(|| error("missing_pipe"))?);
        Ok(Self {
            child,
            reader,
            seq: 0,
            database: None,
        })
    }

    fn request(&mut self, mut frame: Value) -> io::Result<Value> {
        self.seq += 1;
        frame["id"] = json!(self.seq);
        let stdin = self
            .child
            .stdin
            .as_mut()
            .ok_or_else(|| error("closed_pipe"))?;
        writeln!(stdin, "{frame}").map_err(|_| error("runtime_request_failed"))?;
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .map_err(|_| error("runtime_read_failed"))?;
        let answer: Value =
            serde_json::from_str(&line).map_err(|_| error("runtime_invalid_response"))?;
        if answer["id"] != self.seq
            || answer.get("error").is_some()
            || (frame.get("protocol").is_some() && answer["protocol"] != PROTOCOL)
        {
            return Err(error("runtime_refused"));
        }
        answer
            .get("result")
            .cloned()
            .ok_or_else(|| error("missing_runtime_result"))
    }

    fn call(&mut self, op: &str, payload: Value) -> io::Result<Value> {
        self.request(json!({"protocol":PROTOCOL,"operation":op,"payload":payload}))
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn private_dir(parent: &Path, name: &str, create: bool) -> io::Result<PathBuf> {
    let dir = parent.join(name);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if create
        && builder
            .create(&dir)
            .is_err_and(|e| e.kind() != io::ErrorKind::AlreadyExists)
    {
        return Err(error("runtime_storage_unavailable"));
    }
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(error("invalid_runtime_directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(error("runtime_directory_not_private"));
        }
    }
    dir.canonicalize()
}

fn initialize(program: &Path, db: &Path) -> io::Result<()> {
    let dir = db.parent().ok_or_else(|| error("missing_state_dir"))?;
    let schema = Command::new(program)
        .env_clear()
        .current_dir(dir)
        .arg("schema")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| error("schema_unavailable"))?;
    if !schema.status.success() || schema.stdout.is_empty() {
        return Err(error("schema_unavailable"));
    }
    // Publish only a fully initialized database; never repair an existing one by truncating it.
    let tmp = db.with_extension(format!("{}.new", std::process::id()));
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.create_new(true).write(true).open(&tmp)?;
    let result = (|| {
        let schema = std::str::from_utf8(&schema.stdout).map_err(|_| error("schema_rejected"))?;
        let mut conn = rusqlite::Connection::open_with_flags(
            &tmp,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| error("schema_rejected"))?;
        conn.busy_timeout(std::time::Duration::ZERO)
            .map_err(|_| error("schema_rejected"))?;
        {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|_| error("schema_rejected"))?;
            tx.execute_batch(schema)
                .and_then(|()| tx.execute_batch("PRAGMA user_version=1"))
                .and_then(|()| tx.commit())
                .map_err(|_| error("schema_rejected"))?;
        }
        drop(conn);
        fs::hard_link(&tmp, db)
    })();
    let _ = fs::remove_file(&tmp);
    result.map_err(|_| error("schema_initialization_failed"))
}

fn database_id(db: &Path) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = db.symlink_metadata()?;
    if !metadata.is_file() {
        return Err(error("invalid_claim_database"));
    }
    if metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
        return Err(error("claim_database_not_private"));
    }
    Ok(digest(&(metadata.dev(), metadata.ino())))
}

fn open(state_dir: &Path, create: bool) -> io::Result<Pipe> {
    let dir = private_dir(state_dir, "coordination", create)?;
    let db = dir.join("claims.sqlite");
    let program = binary("acativa")?;
    if !db.try_exists()? && create {
        initialize(&program, &db)?;
    }
    let identity = database_id(&db)?;
    let mut pipe = Pipe::open(
        Command::new(program)
            .env_clear()
            .current_dir(&dir)
            .args(["serve", "--database"])
            .arg(&db)
            .args([
                "--workflow-schema",
                WORKFLOW,
                "--projection-schema",
                PROJECTION,
                "--ephemeral-prefix",
                PREFIX,
            ]),
    )?;
    let description = pipe.call("describe", json!({}))?;
    if identity != database_id(&db)? {
        return Err(error("claim_database_changed"));
    }
    pipe.database = Some(identity);
    if description["version"] != RELEASE
        || description["workflowSchema"] != WORKFLOW
        || description["projectionSchema"] != PROJECTION
    {
        return Err(error("acativa_contract_mismatch"));
    }
    Ok(pipe)
}

#[derive(Serialize)]
struct Index {
    // Keep the field order of the canonical handoff serializer.
    conclusions: Vec<String>,
    verified: Vec<String>,
    files: Vec<Value>,
    decisions: Vec<String>,
    risks: Vec<String>,
}

fn resources(action: &Value) -> io::Result<Vec<String>> {
    action["scope"]
        .as_array()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| error("missing_scope"))?
        .iter()
        .map(|path| {
            if !path.is_string() {
                return Err(error("invalid_path"));
            }
            Ok(digest(path))
        })
        .collect()
}

fn gate(work: &Value, action: &Value, dir: &Path, identity: &str) -> io::Result<()> {
    let wanted = resources(action)?;
    let mut active = Vec::new();
    for other in work["actions"]
        .as_array()
        .ok_or_else(|| error("missing_actions"))?
    {
        if other["id"] != action["id"]
            && matches!(
                other["state"].as_str(),
                Some("running" | "stop_requested" | "proposed" | "unknown")
            )
        {
            active.extend(resources(other)?);
        }
    }
    let index = Index {
        conclusions: vec![digest(&work["goal"])],
        verified: Vec::new(),
        files: Vec::new(),
        decisions: vec![identity.to_owned(), digest(&action["ack"])],
        risks: Vec::new(),
    };
    check_dispatch(
        dir,
        identity,
        &digest(&work["requirements"]),
        &index,
        &wanted,
        &active,
    )
}

fn check_dispatch(
    dir: &Path,
    identity: &str,
    acceptance: &str,
    index: &Index,
    wanted: &[String],
    active: &[String],
) -> io::Result<()> {
    let home = private_dir(dir, "decisions", true)?;
    let mut pipe = Pipe::open(
        Command::new(binary("aor")?)
            .env_clear()
            .current_dir(&home)
            .arg("--data-dir")
            .arg(&home)
            .arg("serve"),
    )?;
    let manifest = wanted
        .iter()
        .map(|name| format!("[[resource]]\nname=\"{name}\"\nkind=\"path\"\nexclusive=true\n"))
        .collect::<String>();
    let result = pipe.request(
        json!({"method":"check","params":{"kind":"dispatch","detail":{
            "completion_channel":"receipt","notification":"on_complete",
            "write_paths":wanted,"acceptance":acceptance,"trace_id":identity,
            "handoff_index":index,"handoff_sha256":digest(&index),
            "manifest":manifest,"resources":wanted,"active_leases":active
        }}}),
    )?;
    let findings = result["findings"]
        .as_array()
        .ok_or_else(|| error("missing_gate_results"))?;
    if result["verdict"] == "refuse" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dispatch_refused",
        ));
    }
    if result["verdict"] != "allow"
        || !["dispatch", "resource", "handoff"].iter().all(|gate| {
            findings
                .iter()
                .any(|finding| finding["gate"] == *gate && finding["severity"] == "info")
        })
    {
        return Err(error("dispatch_refused"));
    }
    Ok(())
}

fn expiry() -> io::Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("clock_unavailable"))?;
    let ms = u64::try_from(now.as_millis()).map_err(|_| error("invalid_clock"))?;
    ms.checked_add(LEASE_MS)
        .ok_or_else(|| error("invalid_clock"))
}

fn field<'a>(v: &'a Value, k: &str) -> io::Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| error("missing_claim_identity"))
}

pub fn claim_intent(work: &Value, action: &Value) -> io::Result<Value> {
    super::validate(work, "start", action).map_err(io::Error::other)?;
    if action["state"] != "acknowledged" || !action["ack"].is_object() {
        return Err(error("missing_acknowledgement"));
    }
    Ok(assignment_intent(work, action))
}

fn assignment_intent(work: &Value, action: &Value) -> Value {
    let owner = digest(&(&action["agent"], &action["model"]));
    let assignment = digest(&(
        &action["policyId"],
        &action["stepId"],
        &action["scope"],
        &action["dependsOn"],
        &action["step"],
        &action["ack"],
        &owner,
    ));
    let identity = digest(&(
        &work["workId"],
        &work["generation"],
        &work["epoch"],
        &action["id"],
        &action["assignmentRev"],
        &assignment,
    ));
    json!({"identity":identity,"claimant":owner,"assignment":assignment,"context":digest(&work["workId"])})
}

pub fn file_intent(work: &Value, action: &Value, payload: &Value) -> io::Result<Value> {
    super::validate(work, "start", action).map_err(io::Error::other)?;
    if action["state"] != "proposed"
        || action["reviewed"] != true
        || action["coordinated"] != true
        || !action["receipt"].is_object()
        || !action["proposal"].is_object()
        || ["workId", "epoch", "generation"]
            .iter()
            .any(|key| work[*key] != payload[*key])
        || action["proposal"]["path"] != payload["artifact"]["path"]
        || action["proposal"]["sha256"] != payload["artifact"]["sha256"]
        || action["proposal"]["baseSha256"] != payload["baseSha256"]
        || action["id"] != payload["id"]
        || action["receipt"]["artifact"].is_object()
    {
        return Err(error("publication_not_approved"));
    }
    let turn = assignment_intent(work, action);
    let assignment = digest(&(
        "write-artifact",
        &turn,
        payload,
        &action["receipt"],
        &work["goal"],
        &work["requirements"],
    ));
    Ok(
        json!({"identity":digest(&("write-artifact",&assignment)),"assignment":assignment,
        "claimant":digest(&("write-artifact",&turn["claimant"])),"context":turn["context"]}),
    )
}

fn definition(identity: &str, owner: &str) -> (Value, Value) {
    let workflow = json!({
        "schema":WORKFLOW,"metadata":{"id":format!("{PREFIX}{identity}"),"name":"Assigned work","version":"1"},
        "actorSlots":[{"id":"worker","kind":"actor","label":"Worker","entry":true}],
        "initial":"assigned",
        "states":[{"id":"assigned","kind":"actor","label":"Assigned","binding":"worker"},
            {"id":"finished","kind":"succeed","label":"Finished"},{"id":"failed","kind":"fail","label":"Failed"}],
        "transitions":[{"id":"finish","from":"assigned","to":"finished","event":"success"},
                       {"id":"fail","from":"assigned","to":"failed","event":"failure"}]
    });
    let bindings = json!([{"slotId":"worker","valueId":owner,"revision":1}]);
    (workflow, bindings)
}

fn grant(intent: &Value, run: &str, command: &str, attempt: &str) -> Value {
    json!({"runId":run,"commandId":command,"claimant":intent["claimant"],"attemptToken":attempt,
        "renewAfterMs":LEASE_MS/2,"identity":intent["identity"],"database":intent["database"],
        "context":intent["context"],"assignment":intent["assignment"]})
}

fn command_identity(intent: &Value, run: &str, snapshot: &Value) -> io::Result<Value> {
    let identity = field(intent, "identity")?;
    let owner = field(intent, "claimant")?;
    let (workflow, bindings) = definition(identity, owner);
    if snapshot["runId"] != run
        || snapshot["definitionDigest"] != digest(&workflow)
        || snapshot["semanticsDigest"] != digest(&(&workflow, &bindings))
        || snapshot["input"]["assignment"] != field(intent, "assignment")?
        || snapshot["contextId"] != field(intent, "context")?
    {
        return Err(error("claim_identity_mismatch"));
    }
    let commands = snapshot["commands"]
        .as_object()
        .filter(|m| m.len() == 1)
        .ok_or_else(|| error("ambiguous_claim"))?;
    let (command, c) = commands
        .iter()
        .next()
        .ok_or_else(|| error("missing_claim"))?;
    if c["id"] != *command || c["kind"] != "actor" || c["bindingId"] != "worker" {
        return Err(error("unexpected_command"));
    }
    let reference =
        json!({"runId":run,"commandId":command,"attemptToken":field(c,"attemptToken")?});
    if intent.get("command").is_some_and(|pin| pin != &reference) {
        return Err(error("claim_command_mismatch"));
    }
    Ok(reference)
}

fn lookup_command(ac: &mut Pipe, intent: &Value) -> io::Result<Option<(Value, String)>> {
    if intent.get("database").is_some() {
        verify_store(ac, intent)?;
    }
    let found = ac.call(
        "lookup",
        json!({"idempotencyKey":field(intent,"identity")?}),
    )?;
    if found.is_null() {
        return Ok(None);
    }
    let run = found
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| error("invalid_claim_run"))?;
    let snapshot = ac.call("snapshot", json!({"runId":run}))?;
    let key = command_identity(intent, run, &snapshot)?;
    let id = field(&key, "commandId")?;
    let status = field(&snapshot["commands"][id], "status")?;
    Ok(Some((
        grant(intent, run, id, field(&key, "attemptToken")?),
        status.to_owned(),
    )))
}

/// A negative observation is not proof that a submitted claim cannot still arrive.
pub fn lookup_grant(state_dir: &Path, intent: &Value) -> io::Result<Option<Value>> {
    match lookup_command(&mut open(state_dir, false)?, intent)? {
        None => Ok(None),
        Some((reference, status)) => match status.as_str() {
            "pending" => Ok(None),
            "claimed" | "running" | "cancel-requested" | "cancelled" | "succeeded" | "failed" => {
                Ok(Some(reference))
            }
            _ => Err(error("claim_requires_reconciliation")),
        },
    }
}

/// Only after the original executor has confirmed non-dispatch. Cancellation
/// serializes with claim in Acativa; observing pending alone does not.
pub fn reconcile_unsent(state_dir: &Path, intent: &Value) -> io::Result<bool> {
    let mut ac = open(state_dir, false)?;
    verify_store(&ac, intent)?;
    let Some((reference, status)) = lookup_command(&mut ac, intent)? else {
        return Ok(false);
    };
    match status.as_str() {
        "pending" | "cancelled" => {}
        "claimed" | "running" | "cancel-requested" if intent.get("command").is_some() => {}
        _ => return Err(error("unexpected_claim_state")),
    }
    settle_on(&mut ac, &reference, "stopped", &Value::Null)?;
    Ok(true)
}

fn verify_store(ac: &Pipe, record: &Value) -> io::Result<()> {
    if ac.database.as_deref() != Some(field(record, "database")?) {
        return Err(error("claim_database_mismatch"));
    }
    Ok(())
}

fn admit(ac: &mut Pipe, intent: &Value, binding: &Value) -> io::Result<Value> {
    let identity = field(intent, "identity")?;
    let (workflow, bindings) = definition(identity, field(intent, "claimant")?);
    ac.call(
        "admit",
        json!({
            "revisionDigest":digest(&workflow),"semanticsDigest":digest(&(&workflow,&bindings)),
            "workflow":workflow,"bindings":bindings,"input":{"assignment":intent["assignment"]},
            "contextId":intent["context"],"idempotencyKey":identity,"runBinding":binding
        }),
    )
}

/// Persist each next boundary before sending either admit or claim.
pub fn authorize(
    work: &Value,
    action: &Value,
    state_dir: &Path,
    publication: Option<&Value>,
    checkpoint: impl FnMut(&Value, &Value) -> io::Result<()>,
) -> io::Result<Value> {
    let intent = match publication {
        Some(payload) => file_intent(work, action, payload)?,
        None => claim_intent(work, action)?,
    };
    gate(work, action, state_dir, field(&intent, "identity")?)?;
    authorize_intent(
        state_dir,
        publication.is_none(),
        intent,
        &json!({"epoch":work["epoch"],"policy":action["policyId"]}),
        checkpoint,
    )
}

fn authorize_intent(
    state_dir: &Path,
    create: bool,
    intent: Value,
    binding: &Value,
    mut checkpoint: impl FnMut(&Value, &Value) -> io::Result<()>,
) -> io::Result<Value> {
    let identity = field(&intent, "identity")?;
    let owner = field(&intent, "claimant")?;
    let mut ac = open(state_dir, create)?;
    let (workflow, bindings) = definition(identity, owner);
    let revision = digest(&workflow);
    let semantics = digest(&(&workflow, &bindings));
    let mut admission = intent.clone();
    admission["database"] = json!(ac.database);
    checkpoint(&intent, &admission)?;
    let admit = admit(&mut ac, &admission, binding)?;
    let run = field(&admit["snapshot"], "runId")?;
    // A fresh claim must never cause an already started effect to be replayed.
    if admit["created"] != true {
        return Err(error("claim_requires_reconciliation"));
    }
    let definition = ac.call("definition", json!({"revisionDigest":revision}))?;
    if admit["snapshot"]["definitionDigest"] != revision
        || definition["revisionDigest"] != revision || definition["semanticsDigest"] != semantics
        || !definition["bindings"].as_array().is_some_and(|bindings| matches!(bindings.as_slice(), [b] if b["slotId"] == "worker" && b["valueId"] == owner && b["revision"] == 1)) {
        return Err(error("claim_definition_mismatch"));
    }
    let mut claiming = admission.clone();
    claiming["command"] = command_identity(&admission, run, &admit["snapshot"])?;
    checkpoint(&admission, &claiming)?;
    let claim = ac.call(
        "claim",
        json!({"runId":run,"claimant":owner,"leaseUntilUnixMs":expiry()?}),
    )?;
    let command = field(&claim, "id")?;
    let attempt = field(&claim, "attemptToken")?;
    if claim["kind"] != "actor"
        || claim["bindingId"] != "worker"
        || claim["status"] != "claimed"
        || claiming["command"]["commandId"] != command
        || claiming["command"]["attemptToken"] != attempt
    {
        return Err(error("unexpected_command"));
    }
    let started = ac.call(
        "event",
        json!({"runId":run,"claimant":owner,"event":{
            "type":"command-started","command_id":command,"attempt_token":attempt
        }}),
    )?;
    if started["commands"][command]["status"] != "running"
        || started["commands"][command]["attemptToken"] != attempt
    {
        return Err(error("claim_not_started"));
    }
    issue(
        &mut ac,
        grant(&claiming, run, command, attempt),
        &definition,
    )
}

fn issue(ac: &mut Pipe, mut lease: Value, definition: &Value) -> io::Result<Value> {
    lease["authorizationDigest"] =
        json!(field(&definition["authorization"], "authorizationDigest")?);
    lease["bindingDigest"] = json!(field(&definition["authorization"], "bindingDigest")?);
    lease["runtimeVersion"] = json!(RELEASE);
    lease["leaseUntilUnixMs"] = json!(extend(ac, &lease)?);
    Ok(lease)
}

fn extend(ac: &mut Pipe, grant: &Value) -> io::Result<u64> {
    extend_until(ac, grant, expiry()?)
}

fn extend_until(ac: &mut Pipe, grant: &Value, until: u64) -> io::Result<u64> {
    verify_store(ac, grant)?;
    // Acativa's plain renew only compares command and owner. The authorize
    // transaction also fences the run, attempt, live lease and policy.
    ac.call(
        "authorize",
        json!({"runId":field(grant,"runId")?,"claimant":field(grant,"claimant")?,
        "commandId":field(grant,"commandId")?,"attemptToken":field(grant,"attemptToken")?,
        "leaseUntilUnixMs":until,"expectedAuthorizationDigest":field(grant,"authorizationDigest")?}),
    )?;
    Ok(until)
}

pub fn renew(state_dir: &Path, grant: &Value) -> io::Result<u64> {
    extend(&mut open(state_dir, false)?, grant)
}

pub fn settle(state_dir: &Path, grant: &Value, state: &str, receipt: &Value) -> io::Result<()> {
    let mut ac = open(state_dir, false)?;
    verify_store(&ac, grant)?;
    settle_on(&mut ac, grant, state, receipt)
}

fn settle_on(ac: &mut Pipe, grant: &Value, state: &str, receipt: &Value) -> io::Result<()> {
    let command = field(grant, "commandId")?;
    let attempt = field(grant, "attemptToken")?;
    let claimant = field(grant, "claimant")?;
    let run = field(grant, "runId")?;
    let key = json!({"runId":run,"commandId":command,"attemptToken":attempt});
    let record =
        json!({"identity":field(grant,"identity")?,"state":state,"receiptSha256":digest(receipt)});
    let prior = ac.call("receipt", key.clone())?;
    if !prior.is_null() {
        return if prior == record {
            Ok(())
        } else {
            Err(error("claim_receipt_conflict"))
        };
    }
    let mut event = json!({"command_id":command,"attempt_token":attempt});
    match state {
        "completed" => {
            event["type"] = json!("command-succeeded");
            event["output"] = record.clone();
        }
        "failed" => {
            event["type"] = json!("command-failed");
            event["class"] = json!("permanent");
            event["code"] = json!("execution_failed");
        }
        "stopped" => {
            let mut snapshot = ac.call("snapshot", json!({"runId":run}))?;
            if command_identity(grant, run, &snapshot)? != key
                || ac.call("lookup", json!({"idempotencyKey":field(grant,"identity")?}))? != run
            {
                return Err(error("claim_command_mismatch"));
            }
            if snapshot["status"] == "running" {
                snapshot = ac.call(
                    "event",
                    json!({"runId":run,"claimant":claimant,"event":{"type":"cancel-requested"}}),
                )?;
            }
            // Acativa cancels a claim not yet started directly, without an acknowledgement event.
            if snapshot["commands"][command]["status"] == "cancelled"
                && snapshot["commands"][command]["attemptToken"] == attempt
            {
                return Ok(());
            }
            event["type"] = json!("cancellation-acknowledged");
        }
        _ => return Err(error("unresolved_action")),
    }
    ac.call(
        "complete",
        json!({"runId":run,"claimant":claimant,"event":event,"receipt":record}),
    )?;
    if ac.call("receipt", key)? != record {
        return Err(error("claim_receipt_missing"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_lease(ac: &mut Pipe, resource: &Value, short: bool) -> io::Result<(Value, Value)> {
        let owner = digest(&(std::env::current_exe()?, std::process::id()));
        let mut intent = json!({"identity":digest(&(&owner,resource)),"database":ac.database,
            "claimant":owner,"assignment":digest(resource),"context":digest(&std::env::current_exe()?)});
        let admitted = admit(ac, &intent, resource)?;
        assert_eq!(admitted["created"], true);
        let snapshot = &admitted["snapshot"];
        let run = field(snapshot, "runId")?;
        let definition = ac.call(
            "definition",
            json!({"revisionDigest":snapshot["definitionDigest"]}),
        )?;
        intent["command"] = command_identity(&intent, run, snapshot)?;
        let claim = ac.call(
            "claim",
            json!({"runId":run,"claimant":owner,"leaseUntilUnixMs":expiry()?}),
        )?;
        let id = field(&claim, "id")?;
        let token = field(&claim, "attemptToken")?;
        ac.call(
            "event",
            json!({"runId":run,"claimant":owner,"event":{
            "type":"command-started","command_id":id,"attempt_token":token}}),
        )?;
        let mut lease = issue(ac, grant(&intent, run, id, token), &definition)?;
        if short {
            let until = expiry()? - LEASE_MS + 1000;
            lease["leaseUntilUnixMs"] = json!(extend_until(ac, &lease, until)?);
        }
        Ok((intent, lease))
    }

    fn schema_program(dir: &Path, sql: &str) -> io::Result<PathBuf> {
        let program = dir.join("acativa");
        fs::write(
            &program,
            format!("#!/bin/sh\n[ \"$1\" = schema ] || exit 64\ncat <<'SQL'\n{sql}SQL\n"),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
        }
        Ok(program)
    }

    #[test]
    fn initialize_applies_schema_in_one_in_process_transaction() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let store = tempfile::tempdir()?;
        let program = schema_program(
            home.path(),
            "CREATE TABLE example (id TEXT PRIMARY KEY, value INTEGER NOT NULL);\nINSERT INTO example VALUES ('x', 1);\n",
        )?;
        let db = store.path().join("claims.sqlite");
        initialize(&program, &db)?;
        let conn =
            rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|_| error("schema_rejected"))?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|_| error("schema_rejected"))?;
        let value: i64 = conn
            .query_row("SELECT value FROM example WHERE id='x'", [], |row| {
                row.get(0)
            })
            .map_err(|_| error("schema_rejected"))?;
        assert_eq!((version, value), (1, 1));
        assert_eq!(
            fs::read_dir(store.path())?
                .collect::<io::Result<Vec<_>>>()?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn initialize_rejects_bad_schema_without_publishing_a_store() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let store = tempfile::tempdir()?;
        let program = schema_program(home.path(), "CREATE TABLE broken (\n")?;
        let db = store.path().join("claims.sqlite");
        assert!(initialize(&program, &db).is_err());
        assert!(!db.try_exists()?);
        assert!(
            fs::read_dir(store.path())?
                .collect::<io::Result<Vec<_>>>()?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the installed Acativa runtime"]
    fn live_file_permission_is_independent_and_read_only() -> io::Result<()> {
        use crate::work::artifact::{Proposal, files, sha256};
        let state = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        drop(open(state.path(), true)?);
        let path = state.path().join("coordination/claims.sqlite");
        // Keep a real WAL connection open while the official process commits.
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        let mode: String = db
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let mut ac = open(state.path(), false)?;
        let note = root.path().join("note.md");
        fs::write(&note, b"Draft")?;
        let source = sha256(&fs::read(&note)?);
        let p = Proposal::parse(
            json!({"path":"note.md","baseSha256":source,"content":"Reviewed"}),
            &["note.md".into()],
        )
        .unwrap();
        let (_, original) = file_lease(&mut ac, &json!({"source":note,"sha256":source}), true)?;
        let reading =
            authority::Authority::issued(state.path(), Some(original.clone()), false, true);
        let version = || {
            db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let before = version();
        let wal = path.with_extension("sqlite-wal");
        let wal_hash = sha256(&fs::read(&wal)?);
        reading.check().unwrap();
        assert_eq!(version(), before);
        assert_eq!(sha256(&fs::read(&wal)?), wal_hash);
        std::thread::sleep(std::time::Duration::from_millis(1050));
        assert_eq!(reading.check().unwrap_err(), "lease_expired");
        let mut approval =
            authority::Authority::issued(state.path(), Some(original.clone()), true, true);
        approval.bind_proposal(&p);
        assert!(approval.install(&p).is_err());
        let (identity, permit) = file_lease(
            &mut ac,
            &json!({"publish":note,"artifact":p.receipt(),"base":source}),
            false,
        )?;
        approval.bind_file(&identity, &permit).unwrap();
        let mut p = p;
        let stage = files::stage(root.path(), &p).unwrap();
        p.stamp = Some(stage.stamp);
        stage.install(&p, Some(&approval)).unwrap();
        assert!(files::installed(root.path(), &p).unwrap());
        assert_eq!(fs::read(&note)?, b"Reviewed");
        assert_eq!(reading.check().unwrap_err(), "lease_expired");
        let deadline: i64 = db
            .query_row(
                "SELECT lease_until FROM strategy_commands WHERE command_id=?1",
                [field(&original, "commandId")?],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(original["leaseUntilUnixMs"], deadline);
        Ok(())
    }

    #[test]
    #[ignore = "requires the installed Acativa runtime"]
    fn installation_rejects_revoked_and_elapsed_file_authority() -> io::Result<()> {
        use crate::work::artifact::{Proposal, files, sha256};
        let home = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        let mut ac = open(home.path(), true)?;
        for name in ["revoked.md", "elapsed.md", "source.md"] {
            let path = root.path().join(name);
            fs::write(&path, b"original")?;
            let base = sha256(&fs::read(&path)?);
            let p = Proposal::parse(
                json!({"path":name,"baseSha256":base,"content":"New"}),
                &[name.into()],
            )
            .unwrap();
            let (_, turn) = file_lease(&mut ac, &json!({"read":path,"sha256":base}), false)?;
            let mut access =
                authority::Authority::issued(home.path(), Some(turn.clone()), true, true);
            access.bind_proposal(&p);
            let (intent, lease) = file_lease(
                &mut ac,
                &json!({"publish":path,"artifact":p.receipt(),"base":base}),
                name == "elapsed.md",
            )?;
            access.bind_file(&intent, &lease).unwrap();
            let stage = files::stage(root.path(), &p).unwrap();
            if name == "elapsed.md" {
                std::thread::sleep(std::time::Duration::from_millis(1050));
            } else {
                let revoke = if name == "source.md" { &turn } else { &lease };
                ac.call(
                    "event",
                    json!({"runId":revoke["runId"],"claimant":revoke["claimant"],
                    "event":{"type":"cancel-requested"}}),
                )?;
            }
            assert_eq!(
                stage.install(&p, Some(&access)).unwrap_err(),
                if name == "elapsed.md" {
                    "lease_expired"
                } else {
                    "publication_denied"
                }
            );
            assert_eq!(fs::read(&path)?, b"original");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires the installed Acativa runtime"]
    fn renew_exact_live_file_lease_and_reject_after_cancellation() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let file = tempfile::NamedTempFile::new_in(home.path())?;
        let resource = digest(&file.path());
        let claimant = digest(&(std::env::current_exe()?, std::process::id()));
        let mut ac = open(home.path(), true)?;
        let intent = json!({"identity":digest(&(&resource,"exclusive-lock")),
            "database":ac.database,"claimant":claimant,"assignment":resource,"context":digest(&home.path())});
        let admitted = admit(&mut ac, &intent, &json!({"resource":resource}))?;
        let snapshot = &admitted["snapshot"];
        let run = field(snapshot, "runId")?;
        let definition = ac.call(
            "definition",
            json!({"revisionDigest":snapshot["definitionDigest"]}),
        )?;
        let claimed = ac.call(
            "claim",
            json!({"runId":run,"claimant":claimant,"leaseUntilUnixMs":expiry()?}),
        )?;
        let id = field(&claimed, "id")?;
        let token = field(&claimed, "attemptToken")?;
        file.as_file().lock()?;
        ac.call(
            "event",
            json!({"runId":run,"claimant":claimant,"event":{
            "type":"command-started","command_id":id,"attempt_token":token}}),
        )?;
        let lease = issue(&mut ac, grant(&intent, run, id, token), &definition)?;
        let until = lease["leaseUntilUnixMs"].as_u64().unwrap();
        drop(ac);
        let renewed = renew(home.path(), &lease)?;
        assert!(renewed >= until);
        let observer = authority::Authority::issued(home.path(), Some(lease.clone()), false, false);
        observer.check().unwrap();
        let mut ac = open(home.path(), false)?;
        let active = ac.call("snapshot", json!({"runId":run}))?;
        assert_eq!(active["commands"][id]["attemptToken"], token);
        assert_eq!(active["commands"][id]["status"], "running");
        ac.call(
            "event",
            json!({"runId":run,"claimant":claimant,"event":{"type":"cancel-requested"}}),
        )?;
        assert_eq!(observer.check().unwrap_err(), "lease_inactive");
        file.as_file().unlock()?;
        ac.call(
            "event",
            json!({"runId":run,"claimant":claimant,"event":{
            "type":"cancellation-acknowledged","command_id":id,"attempt_token":token}}),
        )?;
        assert!(renew(home.path(), &lease).is_err());
        assert_eq!(
            ac.call("snapshot", json!({"runId":run}))?["status"],
            "cancelled"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the installed Acativa runtime"]
    fn reconcile_real_admission_and_claim_by_original_identity() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let file = tempfile::NamedTempFile::new_in(home.path())?;
        file.as_file().lock()?;
        let claimant = digest(&(std::env::current_exe()?, std::process::id()));
        let mut ac = open(home.path(), true)?;
        let foreign = open(other.path(), true)?;
        let resource = digest(&file.path());
        let mut admission = json!({"identity":digest(&(&resource,"release")),
            "database":ac.database,"claimant":claimant,
            "assignment":resource,"context":digest(&home.path())});
        assert!(!reconcile_unsent(home.path(), &admission)?);
        let first = admit(&mut ac, &admission, &json!({"resource":resource}))?;
        let run = field(&first["snapshot"], "runId")?;
        let key = command_identity(&admission, run, &first["snapshot"])?;
        assert!(lookup_grant(home.path(), &admission)?.is_none());
        assert!(reconcile_unsent(home.path(), &admission)?);
        assert_eq!(
            ac.call("snapshot", json!({"runId":run}))?["status"],
            "cancelled"
        );
        assert!(reconcile_unsent(home.path(), &admission)?);

        admission["identity"] = json!(digest(&(&resource, "unlock")));
        let next = admit(&mut ac, &admission, &json!({"resource":resource}))?;
        let run = field(&next["snapshot"], "runId")?;
        let command = command_identity(&admission, run, &next["snapshot"])?;
        admission["command"] = command.clone();
        assert!(lookup_grant(home.path(), &admission)?.is_none());
        let claimed = ac.call(
            "claim",
            json!({"runId":run,"claimant":claimant,"leaseUntilUnixMs":expiry()?}),
        )?;
        assert_eq!(claimed["status"], "claimed");
        assert_eq!(claimed["id"], command["commandId"]);
        assert_eq!(claimed["attemptToken"], command["attemptToken"]);
        drop(ac);

        let mut mismatch = admission.clone();
        mismatch["command"] = key;
        assert!(reconcile_unsent(home.path(), &mismatch).is_err());
        assert!(reconcile_unsent(other.path(), &admission).is_err());
        assert_ne!(foreign.database.as_deref(), admission["database"].as_str());
        let mut reopened = open(home.path(), false)?;
        assert_eq!(
            reopened.call("snapshot", json!({"runId":run}))?["commands"]
                [field(&command, "commandId")?]["status"],
            "claimed"
        );
        assert_eq!(
            lookup_grant(home.path(), &admission)?.unwrap()["attemptToken"],
            claimed["attemptToken"]
        );
        assert!(reconcile_unsent(home.path(), &admission)?);
        drop(reopened);
        let final_state = open(home.path(), false)?.call("snapshot", json!({"runId":run}))?;
        assert_eq!(final_state["status"], "cancelled");
        assert_eq!(
            final_state["commands"][field(&command, "commandId")?]["status"],
            "cancelled"
        );
        assert!(reconcile_unsent(home.path(), &admission)?);
        file.as_file().unlock()?;
        Ok(())
    }

    #[test]
    #[ignore = "requires the installed AOR and Acativa runtimes"]
    fn resource_refusal_and_durable_negative_lookup() -> io::Result<()> {
        let state = tempfile::tempdir()?;
        let file = tempfile::NamedTempFile::new()?;
        let resources = [digest(&file.path())];
        let id = digest(&resources);
        let acceptance = digest(&"Exclusive access");
        let index = Index {
            conclusions: vec![acceptance.clone()],
            verified: Vec::new(),
            files: Vec::new(),
            decisions: vec![id.clone()],
            risks: Vec::new(),
        };
        file.as_file().lock()?;
        let blocked = check_dispatch(
            state.path(),
            &id,
            &acceptance,
            &index,
            &resources,
            &resources,
        );
        assert_eq!(blocked.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(!state.path().join("coordination").exists());
        file.as_file().unlock()?;
        check_dispatch(state.path(), &id, &acceptance, &index, &resources, &[])?;
        let key = json!({"identity":id});
        assert!(lookup_grant(state.path(), &key).is_err());
        drop(open(state.path(), true)?);
        assert!(lookup_grant(state.path(), &key)?.is_none());
        Ok(())
    }
}
