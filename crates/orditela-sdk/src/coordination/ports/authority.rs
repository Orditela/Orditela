//! Lease authority is a read-only veto over an already issued capability.
//! The authoritative lease owner and deadline live only in the coordination
//! database, so validation uses a rusqlite read transaction rather than the
//! snapshot returned by the runtime or any inspection of WAL bytes.
use super::{RELEASE, assignment_intent, command_identity, database_id, private_dir};
use crate::work::{Result, State, Work, authorized, check, field};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub struct Authority {
    dir: PathBuf,
    turn: Option<Value>,
    file: Option<Value>,
    consent: bool,
    frozen: bool,
    approval: Option<Value>,
    launch_binding: Option<Value>,
}

fn matches_grant(intent: &Value, grant: &Value) -> Result<()> {
    check(
        ["identity", "assignment", "claimant", "context"]
            .iter()
            .all(|k| intent[*k].is_string() && intent[*k] == grant[*k]),
        "grant_identity",
    )
}

pub fn current(work: &Work, index: usize, dir: &Path, consent: bool) -> Result<Authority> {
    work.ready()?;
    let action = work.actions.get(index).ok_or("unknown_action")?;
    let view = work.view()?;
    let subject = authorized(&view, &action.task.id)?;
    crate::coordination::validate(&view, "start", subject)?;
    check(
        !action.settled && action.execution_grant.is_none(),
        "inactive_assignment",
    )?;
    let issued = matches!(action.state, State::Running | State::Proposed) && action.coordinated;
    check(issued == action.grant.is_some(), "missing_current_grant")?;
    if let Some(g) = &action.grant {
        let intent = action.intent.as_ref().ok_or("missing_claim")?;
        matches_grant(&assignment_intent(&view, subject), g)?;
        check(
            intent["database"] == g["database"]
                && ["runId", "commandId", "attemptToken"]
                    .iter()
                    .all(|k| intent["command"][*k] == g[*k]),
            "grant_identity",
        )?;
    }
    let mut authority = Authority::issued(
        dir,
        action.grant.clone(),
        consent && action.state == State::Proposed,
        action.state == State::Proposed,
    );
    if let Some(p) = &action.proposal {
        authority.bind_proposal(p);
    }
    if matches!(action.state, State::Running | State::Acknowledging) {
        authority.launch_binding = action.binding.clone();
    }
    authority.check()?;
    Ok(authority)
}

impl Authority {
    pub(super) fn for_file(
        dir: &Path,
        grant: Value,
        proposal: &crate::work::artifact::Proposal,
    ) -> Self {
        let mut access = Self::issued(dir, None, false, true);
        access.bind_proposal(proposal);
        access.file = Some(grant);
        access
    }
    pub(crate) fn launch(&self, binding: &Value) -> Result<()> {
        check(
            self.launch_binding.as_ref() == Some(binding) && self.file.is_none() && !self.consent,
            "launch_identity",
        )?;
        self.check()
    }
    pub(super) fn bind_proposal(&mut self, p: &crate::work::artifact::Proposal) {
        self.approval =
            Some(serde_json::json!({"baseSha256":p.base_sha256,"artifact":p.receipt()}));
    }
    pub(super) fn issued(dir: &Path, turn: Option<Value>, consent: bool, frozen: bool) -> Self {
        Self {
            dir: dir.to_owned(),
            turn,
            file: None,
            consent,
            frozen,
            approval: None,
            launch_binding: None,
        }
    }
    pub fn bind_file(&mut self, intent: &Value, grant: &Value) -> Result<()> {
        let prior = self.turn.as_ref().ok_or("missing_turn_grant")?;
        matches_grant(intent, grant)?;
        check(
            self.frozen
                && self.consent
                && self.file.is_none()
                && grant["identity"] != prior["identity"]
                && grant["database"] == prior["database"]
                && intent["database"] == grant["database"]
                && ["runId", "commandId", "attemptToken"]
                    .iter()
                    .all(|k| intent["command"][*k] == grant[*k]),
            "publication_identity",
        )?;
        self.file = Some(grant.clone());
        self.check()
    }

    pub(crate) fn install(&self, p: &crate::work::artifact::Proposal) -> Result<()> {
        check(
            self.approval.as_ref()
                == Some(&serde_json::json!({"baseSha256":p.base_sha256,"artifact":p.receipt()})),
            "publication_identity",
        )?;
        check(
            self.turn.is_none() || self.file.is_some(),
            "file_grant_required",
        )?;
        self.check()
    }

    pub fn check(&self) -> Result<()> {
        let Some(turn) = self.turn.as_ref().or(self.file.as_ref()) else {
            return Ok(());
        };
        let path = private_dir(&self.dir, "coordination", false)
            .map_err(|_| "lease_unavailable")?
            .join("claims.sqlite");
        let id = field(turn, "database")?;
        // Normal SQLite locking sees committed WAL frames. Never use
        // immutable=1 (which would silently omit the WAL), or create a DB.
        let db = checked_connection(&path, id)?;
        let tx = db
            .unchecked_transaction()
            .map_err(|_| "lease_unavailable")?;
        let until = observe(&tx, turn)?;
        if self.frozen {
            check(
                turn["leaseUntilUnixMs"].as_u64() == Some(until),
                "lease_changed",
            )?;
        }
        let file_until = self
            .file
            .as_ref()
            .filter(|_| self.turn.is_some())
            .map(|g| {
                let deadline = observe(&tx, g)?;
                check(
                    g["leaseUntilUnixMs"].as_u64() == Some(deadline),
                    "file_lease_changed",
                )?;
                Ok::<_, String>(deadline)
            })
            .transpose()?;
        drop(tx);
        drop(db);
        check(
            database_id(&path).as_deref().ok() == Some(id),
            "claim_database_mismatch",
        )?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock_unavailable")?
            .as_millis();
        check(
            (self.consent || u128::from(until) > now)
                && file_until.is_none_or(|t| u128::from(t) > now),
            "lease_expired",
        )
    }
}

fn checked_connection(path: &Path, id: &str) -> Result<Connection> {
    check(
        database_id(path).as_deref().ok() == Some(id),
        "claim_database_mismatch",
    )?;
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| "lease_unavailable")?;
    db.busy_timeout(Duration::ZERO)
        .map_err(|_| "lease_unavailable")?;
    {
        let tx = db
            .unchecked_transaction()
            .map_err(|_| "lease_unavailable")?;
        let journal: String = tx
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(|_| "lease_unavailable")?;
        let user_version: i64 = tx
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|_| "lease_unavailable")?;
        let quick_check: String = tx
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(|_| "lease_unavailable")?;
        check(
            journal.eq_ignore_ascii_case("wal") && user_version == 1 && quick_check == "ok",
            "unsupported_claim_database",
        )?;
        drop(tx);
    }
    check(
        database_id(path).as_deref().ok() == Some(id),
        "claim_database_mismatch",
    )?;
    Ok(db)
}

#[cfg(test)]
fn checked_files(path: &Path, id: &str) -> Result<()> {
    checked_connection(path, id).map(|_| ())
}

fn observe(db: &Connection, g: &Value) -> Result<u64> {
    check(g["runtimeVersion"] == RELEASE, "unsupported_claim_version")?;
    let run = field(g, "runId")?;
    let id = field(g, "commandId")?;
    let token = field(g, "attemptToken")?;
    let (snapshot,until):(String,i64)=db.query_row(
        "SELECT r.snapshot_json,c.lease_until
         FROM strategy_runs r JOIN strategy_commands c ON c.run_id=r.run_id
         JOIN strategy_definitions d ON d.revision_digest=r.revision_digest
         JOIN strategy_authorizations a ON a.revision_digest=d.revision_digest
         JOIN strategy_bindings b ON b.revision_digest=d.revision_digest
         WHERE (SELECT value FROM strategy_meta WHERE key='version')='1'
           AND (SELECT user_version FROM pragma_user_version)=1
           AND r.run_id=?1 AND r.idempotency_key=?2 AND r.context_id=?3 AND r.terminal=0
           AND c.command_id=?4 AND c.attempt_token=?5 AND c.kind='actor'
           AND (SELECT count(*) FROM strategy_commands WHERE run_id=r.run_id)=1
           AND c.lease_owner=?6 AND c.status='running' AND c.lease_until IS NOT NULL
           AND a.active=1 AND a.authorization_digest=?7 AND a.binding_digest=?8
           AND a.revision=(SELECT max(revision) FROM strategy_authorizations WHERE revision_digest=r.revision_digest)
           AND d.semantics_digest=r.semantics_digest AND a.semantics_digest=r.semantics_digest
           AND b.slot_id='worker' AND b.value_id=?6 AND b.ordinal=0 AND b.revision=1
           AND b.model='' AND b.reasoning_effort=''
           AND (SELECT count(*) FROM strategy_bindings WHERE revision_digest=r.revision_digest)=1",
        params![run,field(g,"identity")?,field(g,"context")?,id,token,field(g,"claimant")?,
            field(g,"authorizationDigest")?,field(g,"bindingDigest")?],
        |row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(|_|"lease_unavailable")?.ok_or("lease_inactive")?;
    let snapshot: Value = serde_json::from_str(&snapshot).map_err(|_| "invalid_claim_snapshot")?;
    let key = command_identity(g, run, &snapshot).map_err(|_| "claim_identity_mismatch")?;
    check(
        key["commandId"] == id
            && key["attemptToken"] == token
            && snapshot["status"] == "running"
            && snapshot["commands"][id]["status"] == "running",
        "lease_inactive",
    )?;
    u64::try_from(until).map_err(|_| "invalid_lease".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordination::ports::{admit, expiry, grant, issue};
    use serde_json::json;
    use std::fs;

    fn mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn issue_test_lease(state: &Path) -> Value {
        let mut ac = super::super::open(state, true).unwrap();
        let claimant = crate::work::digest(&(std::process::id(), "authority-test"));
        let resource = crate::work::digest(&state);
        let intent = json!({"identity":crate::work::digest(&(&resource,"lease")),
            "database":ac.database,"claimant":claimant,"assignment":resource,
            "context":crate::work::digest(&state)});
        let admitted = admit(&mut ac, &intent, &json!({"resource":resource})).unwrap();
        let snapshot = &admitted["snapshot"];
        let run = snapshot["runId"].as_str().unwrap();
        let definition = ac
            .call(
                "definition",
                json!({"revisionDigest":snapshot["definitionDigest"]}),
            )
            .unwrap();
        let claimed = ac
            .call(
                "claim",
                json!({"runId":run,"claimant":claimant,"leaseUntilUnixMs":expiry().unwrap()}),
            )
            .unwrap();
        let id = claimed["id"].as_str().unwrap();
        let token = claimed["attemptToken"].as_str().unwrap();
        ac.call(
            "event",
            json!({"runId":run,"claimant":claimant,"event":{
                "type":"command-started","command_id":id,"attempt_token":token}}),
        )
        .unwrap();
        issue(&mut ac, grant(&intent, run, id, token), &definition).unwrap()
    }

    #[test]
    fn exact_live_lease_passes_and_cancellation_closes_it() {
        let state = tempfile::tempdir().unwrap();
        let lease = issue_test_lease(state.path());
        let access = Authority::issued(state.path(), Some(lease.clone()), false, true);
        access.check().unwrap();
        let mut ac = super::super::open(state.path(), false).unwrap();
        ac.call(
            "event",
            json!({"runId":lease["runId"],"claimant":lease["claimant"],
                "event":{"type":"cancel-requested"}}),
        )
        .unwrap();
        assert_eq!(access.check().unwrap_err(), "lease_inactive");
    }

    #[test]
    fn copied_wal_contains_committed_lease_but_not_an_uncommitted_tail() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("coordination/claims.sqlite");
        drop(super::super::open(state.path(), true).unwrap());
        // Keep one ordinary rusqlite WAL connection open while the runtime
        // commits, then copy the byte state exactly as a crash-copy fixture.
        let keeper = Connection::open(&path).unwrap();
        keeper.execute_batch("PRAGMA wal_autocheckpoint=0").unwrap();
        let lease = issue_test_lease(state.path());
        let command = lease["commandId"].as_str().unwrap().to_owned();
        let committed: i64 = keeper
            .query_row(
                "SELECT lease_until FROM strategy_commands WHERE command_id=?1",
                [&command],
                |row| row.get(0),
            )
            .unwrap();
        keeper.execute_batch("BEGIN IMMEDIATE").unwrap();
        keeper
            .execute(
                "UPDATE strategy_commands SET lease_until=lease_until+1000 WHERE command_id=?1",
                [&command],
            )
            .unwrap();

        let copied_state = tempfile::tempdir().unwrap();
        let copied_dir = copied_state.path().join("coordination");
        fs::create_dir(&copied_dir).unwrap();
        mode(&copied_dir, 0o700);
        let copied_db = copied_dir.join("claims.sqlite");
        for suffix in ["", "-wal", "-shm"] {
            let name = format!("claims.sqlite{suffix}");
            let source = path.with_file_name(&name);
            if source.exists() {
                fs::copy(&source, copied_dir.join(&name)).unwrap();
                mode(&copied_dir.join(&name), 0o600);
            }
        }
        keeper.execute_batch("ROLLBACK").unwrap();
        let id = database_id(&copied_db).unwrap();
        checked_files(&copied_db, &id).unwrap();
        let copied = Connection::open_with_flags(
            &copied_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        let visible: i64 = copied
            .query_row(
                "SELECT lease_until FROM strategy_commands WHERE command_id=?1",
                [&command],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(visible, committed);
    }

    #[test]
    fn malformed_or_missing_stores_fail_closed() {
        let state = tempfile::tempdir().unwrap();
        let coordination = state.path().join("coordination");
        fs::create_dir(&coordination).unwrap();
        mode(&coordination, 0o700);
        let db = coordination.join("claims.sqlite");
        assert!(checked_files(&db, "missing").is_err());
        fs::write(&db, b"not sqlite").unwrap();
        mode(&db, 0o600);
        let id = database_id(&db).unwrap();
        assert!(checked_files(&db, &id).is_err());
    }
}
