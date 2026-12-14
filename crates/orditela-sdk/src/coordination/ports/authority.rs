//! Acativa 0.3.0's snapshot omits the lease owner and deadline. Its
//! authorize operation extends the lease, so a read must not call it.
//! This projection can only veto an already issued capability.
use super::{RELEASE, assignment_intent, command_identity, database_id, private_dir};
use crate::work::{Result, State, Work, authorized, check, field};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::Value;
use std::{
    io::Read,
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
        checked_files(&path, id)?;
        // Normal SQLite locking sees committed WAL frames. Never use
        // immutable=1 (which would silently omit the WAL), or create a DB.
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "lease_unavailable")?;
        db.busy_timeout(Duration::ZERO)
            .map_err(|_| "lease_unavailable")?;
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

fn checked_files(path: &Path, id: &str) -> Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    check(
        database_id(path).as_deref().ok() == Some(id),
        "claim_database_mismatch",
    )?;
    let mut header = [0u8; 20];
    std::fs::File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| "lease_unavailable")?,
    )
    .read_exact(&mut header)
    .map_err(|_| "lease_unavailable")?;
    check(
        &header[..16] == b"SQLite format 3\0" && (header[18..] == [1, 1] || header[18..] == [2, 2]),
        "unsupported_claim_database",
    )?;
    // Opening an unaccompanied WAL database can create side files even
    // for a read-only connection. Refuse it rather than omitting frames.
    for suffix in ["wal", "shm", "journal"] {
        let side = path.with_extension(format!("sqlite-{suffix}"));
        match side.symlink_metadata() {
            Ok(_) => {
                database_id(&side).map_err(|_| "unsafe_claim_side_file")?;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && (header[18] != 2 || suffix == "journal") => {}
            Err(_) => return Err("unsafe_claim_side_file".into()),
        }
    }
    Ok(())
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
