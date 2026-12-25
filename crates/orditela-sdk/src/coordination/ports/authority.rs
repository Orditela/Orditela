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
    let mut header = [0u8; 100];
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
    let database_page_size = database_page_size(&header);
    check(
        &header[..16] == b"SQLite format 3\0"
            && (header[18..20] == [1, 1] || header[18..20] == [2, 2])
            && database_page_size.is_some(),
        "unsupported_claim_database",
    )?;
    // Opening an unaccompanied or internally inconsistent WAL database can
    // create or recover side files even for a read-only connection. Validate
    // the committed WAL and wal-index chain first, or refuse rather than
    // omitting frames or mutating the store being inspected.
    let wal = path.with_extension("sqlite-wal");
    let shm = path.with_extension("sqlite-shm");
    if header[18] == 2 {
        let wal = read_side_file(&wal)?;
        let shm = read_side_file(&shm)?;
        check(
            valid_wal_environment(database_page_size.unwrap_or_default(), &wal, &shm),
            "unsafe_claim_side_file",
        )?;
    } else {
        check_optional_side(&wal)?;
        check_optional_side(&shm)?;
    }
    check_optional_side(&path.with_extension("sqlite-journal"))
}

fn read_side_file(path: &Path) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags, open};
    database_id(path).map_err(|_| "unsafe_claim_side_file")?;
    let mut bytes = Vec::new();
    std::fs::File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| "unsafe_claim_side_file")?,
    )
    .read_to_end(&mut bytes)
    .map_err(|_| "unsafe_claim_side_file")?;
    Ok(bytes)
}

fn check_optional_side(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => database_id(path)
            .map(|_| ())
            .map_err(|_| "unsafe_claim_side_file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("unsafe_claim_side_file".into()),
    }
}

fn database_page_size(header: &[u8; 100]) -> Option<usize> {
    let raw = u16::from_be_bytes([header[16], header[17]]);
    let size = if raw == 1 { 65_536 } else { usize::from(raw) };
    ((512..=65_536).contains(&size) && size.is_power_of_two()).then_some(size)
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("u32 field"))
}

fn ne16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes(bytes[offset..offset + 2].try_into().expect("u16 field"))
}

fn ne32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().expect("u32 field"))
}

fn checksum(bytes: &[u8], big_endian: bool, seed: [u32; 2]) -> [u32; 2] {
    let mut out = seed;
    for pair in bytes.as_chunks::<8>().0 {
        let decode = |part: &[u8]| {
            let bytes = part.try_into().expect("checksum word");
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        out[0] = out[0].wrapping_add(decode(&pair[..4])).wrapping_add(out[1]);
        out[1] = out[1].wrapping_add(decode(&pair[4..])).wrapping_add(out[0]);
    }
    out
}

fn native_checksum(bytes: &[u8]) -> [u32; 2] {
    let mut out = [0u32; 2];
    for pair in bytes.as_chunks::<8>().0 {
        let decode = |part: &[u8]| u32::from_ne_bytes(part.try_into().expect("checksum word"));
        out[0] = out[0].wrapping_add(decode(&pair[..4])).wrapping_add(out[1]);
        out[1] = out[1].wrapping_add(decode(&pair[4..])).wrapping_add(out[0]);
    }
    out
}

struct WalScan {
    big_endian: bool,
    page_size: usize,
    salt: [u8; 8],
    frame_count: u32,
    valid_frames: u32,
    stale_tail: bool,
    mx_frame: u32,
    n_page: u32,
    frame_checksum: [u32; 2],
    pages: Vec<u32>,
}

fn scan_wal(wal: &[u8]) -> Option<WalScan> {
    const WAL_MAGIC: u32 = 0x377f_0682;
    const WAL_VERSION: u32 = 3_007_000;
    const MAX_PAGE: u32 = 0xffff_fffe;
    if wal.len() < 32 {
        return None;
    }
    let magic = be32(wal, 0);
    let page_size = be32(wal, 8) as usize;
    if magic & !1 != WAL_MAGIC
        || be32(wal, 4) != WAL_VERSION
        || !(512..=65_536).contains(&page_size)
        || !page_size.is_power_of_two()
    {
        return None;
    }
    let frame_size = 24usize.checked_add(page_size)?;
    if !(wal.len() - 32).is_multiple_of(frame_size) {
        return None;
    }
    let frame_count_len = (wal.len() - 32) / frame_size;
    let frame_count = u32::try_from(frame_count_len).ok()?;
    let big_endian = magic & 1 == 1;
    let mut cumulative = checksum(&wal[..24], big_endian, [0, 0]);
    if cumulative != [be32(wal, 24), be32(wal, 28)] {
        return None;
    }
    let salt = wal[16..24].try_into().expect("WAL salt");
    let mut valid_frames = 0u32;
    let mut stale_tail = false;
    let mut mx_frame = 0u32;
    let mut n_page = 0u32;
    let mut frame_checksum = cumulative;
    let mut pages = Vec::with_capacity(frame_count_len);
    for frame in 1..=frame_count_len {
        let start = 32 + (frame - 1) * frame_size;
        let header = &wal[start..start + 24];
        let page = be32(header, 0);
        let commit_pages = be32(header, 4);
        cumulative = checksum(&header[..8], big_endian, cumulative);
        cumulative = checksum(&wal[start + 24..start + frame_size], big_endian, cumulative);
        let current_salt = header[8..16] == salt;
        if page == 0
            || page > MAX_PAGE
            || commit_pages > MAX_PAGE
            || !current_salt
            || cumulative != [be32(header, 16), be32(header, 20)]
        {
            stale_tail = !current_salt;
            break;
        }
        let frame = u32::try_from(frame).ok()?;
        valid_frames = frame;
        pages.push(page);
        if commit_pages != 0 {
            mx_frame = frame;
            n_page = commit_pages;
            frame_checksum = cumulative;
        }
    }
    Some(WalScan {
        big_endian,
        page_size,
        salt,
        frame_count,
        valid_frames,
        stale_tail,
        mx_frame,
        n_page,
        frame_checksum,
        pages,
    })
}

fn wal_frame_block(frame: u32) -> usize {
    if frame <= 4062 {
        0
    } else {
        usize::try_from(1 + (frame - 4063) / 4096).unwrap_or(usize::MAX)
    }
}

fn valid_index(scan: &WalScan, shm: &[u8]) -> bool {
    const BLOCK: usize = 32_768;
    const HASH_OFFSET: usize = 16_384;
    const SLOTS: usize = 8192;
    if scan.mx_frame == 0 {
        return true;
    }
    let mut first = 1u32;
    while first <= scan.mx_frame {
        let block = wal_frame_block(first);
        let capacity = if block == 0 { 4062 } else { 4096 };
        let first_in_block = if block == 0 {
            1
        } else {
            4063 + (u32::try_from(block).unwrap_or(u32::MAX) - 1) * 4096
        };
        if first != first_in_block {
            return false;
        }
        let last = scan.mx_frame.min(first_in_block + capacity - 1);
        let block_start = block.saturating_mul(BLOCK);
        let pgno_start = block_start + if block == 0 { 136 } else { 0 };
        let hash_start = block_start + HASH_OFFSET;
        if hash_start
            .checked_add(BLOCK / 2)
            .is_none_or(|end| end > shm.len())
        {
            return false;
        }
        let mut slots = [0u16; SLOTS];
        for frame in first_in_block..=last {
            let index = frame - first_in_block + 1;
            let page = scan.pages[usize::try_from(frame - 1).unwrap_or(usize::MAX)];
            let pgno_offset = pgno_start + usize::try_from(index - 1).unwrap_or(0) * 4;
            if pgno_offset + 4 > shm.len() || ne32(shm, pgno_offset) != page {
                return false;
            }
            let mut key = usize::try_from(page.wrapping_mul(383) & 8191).unwrap_or(0);
            while slots[key] != 0 {
                key = (key + 1) & 8191;
            }
            slots[key] = u16::try_from(index).unwrap_or(0);
        }
        for (slot, wanted) in slots.iter().enumerate() {
            let found = ne16(shm, hash_start + slot * 2);
            if found == *wanted {
                continue;
            }
            if *wanted != 0 {
                return false;
            }
            let frame = first_in_block
                .checked_add(u32::from(found))
                .and_then(|frame| frame.checked_sub(1));
            if frame.is_none_or(|frame| frame <= scan.mx_frame) {
                return false;
            }
        }
        first = last.saturating_add(1);
        if first == 0 {
            return false;
        }
    }
    true
}

fn valid_shm(scan: &WalScan, shm: &[u8]) -> bool {
    const BLOCK: usize = 32_768;
    if shm.len() < BLOCK || !shm.len().is_multiple_of(BLOCK) || shm[..48] != shm[48..96] {
        return false;
    }
    let header = &shm[..48];
    let encoded_page_size = ne16(header, 14);
    let page_size_matches = if scan.page_size == 65_536 {
        encoded_page_size == 1
    } else {
        usize::from(encoded_page_size) == scan.page_size
    };
    let commit_header_matches = scan.mx_frame == 0
        || (ne32(header, 20) == scan.n_page
            && [ne32(header, 24), ne32(header, 28)] == scan.frame_checksum);
    if ne32(header, 0) != 3_007_000
        || ne32(header, 4) != 0
        || header[12] != 1
        || header[13] != u8::from(scan.big_endian)
        || !page_size_matches
        || native_checksum(&header[..40]) != [ne32(header, 40), ne32(header, 44)]
        || header[32..40] != scan.salt
        || ne32(header, 16) != scan.mx_frame
        || !commit_header_matches
    {
        return false;
    }
    if scan.mx_frame != 0 {
        let blocks = shm.len() / BLOCK;
        if blocks <= wal_frame_block(scan.mx_frame) {
            return false;
        }
    }
    ne32(shm, 96) <= scan.mx_frame && ne32(shm, 128) <= scan.mx_frame && valid_index(scan, shm)
}

fn valid_empty_wal_shm(database_page_size: usize, shm: &[u8]) -> bool {
    const BLOCK: usize = 32_768;
    if shm.len() < BLOCK || !shm.len().is_multiple_of(BLOCK) || shm[..48] != shm[48..96] {
        return false;
    }
    let header = &shm[..48];
    let encoded_page_size = ne16(header, 14);
    let page_size_matches = if database_page_size == 65_536 {
        encoded_page_size == 1
    } else {
        usize::from(encoded_page_size) == database_page_size
    };
    // Recovery of an empty WAL writes a valid header with a zero page size,
    // while a checkpointed or restarted index can retain the database size.
    // Either form is complete because mxFrame=0 directs SQLite to the database.
    (encoded_page_size == 0 || page_size_matches)
        && ne32(header, 0) == 3_007_000
        && ne32(header, 4) == 0
        && header[12] == 1
        && matches!(header[13], 0 | 1)
        && native_checksum(&header[..40]) == [ne32(header, 40), ne32(header, 44)]
        && ne32(header, 16) == 0
        && ne32(shm, 96) == 0
        && ne32(shm, 128) == 0
}

fn valid_wal_environment(database_page_size: usize, wal: &[u8], shm: &[u8]) -> bool {
    // A zero-length WAL is a complete fully checkpointed log, not a truncated
    // header, when the checksummed wal-index agrees that no frames are pending.
    if wal.is_empty() {
        return valid_empty_wal_shm(database_page_size, shm);
    }
    let Some(scan) = scan_wal(wal) else {
        return false;
    };
    scan.page_size == database_page_size
        && scan.mx_frame <= scan.valid_frames
        && (scan.valid_frames == scan.frame_count || scan.stale_tail)
        && valid_shm(&scan, shm)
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
    use crate::work::sha256;
    use serde_json::json;
    use std::{collections::BTreeMap, fs};

    fn mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn wal_fixture() -> (tempfile::TempDir, PathBuf) {
        wal_fixture_inner(0, false)
    }

    fn wal_fixture_with_commits(commits: usize) -> (tempfile::TempDir, PathBuf) {
        wal_fixture_inner(commits, false)
    }

    fn restarted_wal_fixture() -> (tempfile::TempDir, PathBuf) {
        wal_fixture_inner(20, true)
    }

    fn checkpointed_empty_wal_fixture() -> (tempfile::TempDir, PathBuf) {
        wal_fixture_impl(0, false, true)
    }

    fn wal_fixture_inner(commits: usize, restart: bool) -> (tempfile::TempDir, PathBuf) {
        wal_fixture_impl(commits, restart, false)
    }

    fn wal_fixture_impl(
        commits: usize,
        restart: bool,
        checkpoint: bool,
    ) -> (tempfile::TempDir, PathBuf) {
        let source = tempfile::tempdir().unwrap();
        let source_db = source.path().join("claims.sqlite");
        let conn = Connection::open(&source_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE fixture (id INTEGER PRIMARY KEY, value INTEGER NOT NULL);
             INSERT INTO fixture (value) VALUES (0);",
        )
        .unwrap();
        if commits > 0 {
            conn.execute_batch("PRAGMA synchronous=OFF").unwrap();
        }
        for _ in 0..commits {
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                 UPDATE fixture SET value = value + 1 WHERE id = 1;
                 COMMIT;",
            )
            .unwrap();
        }
        if restart {
            let (busy, logged, backfilled): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap();
            assert_eq!(busy, 0);
            assert_eq!(logged, backfilled);
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                 UPDATE fixture SET value = value + 1 WHERE id = 1;
                 COMMIT;",
            )
            .unwrap();
        }
        let conn = if checkpoint {
            drop(conn);
            let conn = Connection::open(&source_db).unwrap();
            let value: i64 = conn
                .query_row("SELECT value FROM fixture WHERE id=1", [], |row| row.get(0))
                .unwrap();
            assert_eq!(value, 0);
            assert_eq!(
                fs::metadata(source_db.with_file_name("claims.sqlite-wal"))
                    .unwrap()
                    .len(),
                0
            );
            conn
        } else {
            conn
        };
        for suffix in ["", "-wal", "-shm"] {
            assert!(
                source_db
                    .with_file_name(format!("claims.sqlite{suffix}"))
                    .is_file()
            );
        }

        let copied = copy_store(&source_db);
        drop(conn);
        copied
    }

    fn copy_store(source_db: &Path) -> (tempfile::TempDir, PathBuf) {
        let state = tempfile::tempdir().unwrap();
        let coordination = state.path().join("coordination");
        fs::create_dir(&coordination).unwrap();
        mode(&coordination, 0o700);
        let db = coordination.join("claims.sqlite");
        for suffix in ["", "-wal", "-shm"] {
            let name = format!("claims.sqlite{suffix}");
            fs::copy(source_db.with_file_name(&name), coordination.join(&name)).unwrap();
            mode(&coordination.join(&name), 0o600);
        }
        (state, db)
    }

    fn tail_wal_fixture(rollback: bool) -> (tempfile::TempDir, PathBuf) {
        tail_wal_fixture_impl(rollback, false)
    }

    fn restarted_commitless_tail_wal_fixture(rollback: bool) -> (tempfile::TempDir, PathBuf) {
        tail_wal_fixture_impl(rollback, true)
    }

    fn tail_wal_fixture_impl(rollback: bool, restart: bool) -> (tempfile::TempDir, PathBuf) {
        let source = tempfile::tempdir().unwrap();
        let source_db = source.path().join("claims.sqlite");
        let conn = Connection::open(&source_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             PRAGMA cache_size=1;
             CREATE TABLE fixture (id INTEGER PRIMARY KEY, value BLOB NOT NULL);
             INSERT INTO fixture (value) VALUES (zeroblob(100));",
        )
        .unwrap();
        if restart {
            let (busy, logged, backfilled): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(RESTART)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap();
            assert_eq!(busy, 0);
            assert!(logged > 0);
            assert_eq!(logged, backfilled);
        }
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        for _ in 0..100 {
            conn.execute_batch("INSERT INTO fixture (value) VALUES (zeroblob(2000))")
                .unwrap();
        }
        if rollback {
            conn.execute_batch("ROLLBACK").unwrap();
        }
        let copied = copy_store(&source_db);
        if !rollback {
            conn.execute_batch("ROLLBACK").unwrap();
        }
        drop(conn);
        copied
    }

    fn grant(database: String) -> Value {
        json!({"database":database,"runtimeVersion":RELEASE,"runId":"run",
            "commandId":"command","attemptToken":"attempt","identity":"identity",
            "context":"context","claimant":"claimant","authorizationDigest":"authorization",
            "bindingDigest":"binding","leaseUntilUnixMs":u64::MAX})
    }

    fn access(state: &Path, database: String) -> Authority {
        Authority::issued(state, Some(grant(database)), false, true)
    }

    fn store_snapshot(state: &Path) -> BTreeMap<String, (u64, String)> {
        let mut files = BTreeMap::new();
        let coordination = state.join("coordination");
        if !coordination.exists() {
            return files;
        }
        for entry in fs::read_dir(coordination).unwrap() {
            let entry = entry.unwrap();
            let bytes = fs::read(entry.path()).unwrap();
            files.insert(
                entry.file_name().to_string_lossy().into_owned(),
                (bytes.len() as u64, sha256(&bytes)),
            );
        }
        files
    }

    fn rewrite_shm_header(shm: &mut [u8]) {
        let checksum = native_checksum(&shm[..40]);
        shm[40..44].copy_from_slice(&checksum[0].to_ne_bytes());
        shm[44..48].copy_from_slice(&checksum[1].to_ne_bytes());
        let header: [u8; 48] = shm[..48].try_into().unwrap();
        shm[48..96].copy_from_slice(&header);
    }

    #[test]
    fn complete_wal_side_files_pass_validation_and_are_not_touched() {
        let (state, db) = wal_fixture();
        let id = database_id(&db).unwrap();
        checked_files(&db, &id).unwrap();
        let before = store_snapshot(state.path());
        assert_eq!(store_snapshot(state.path()), before);
    }

    #[test]
    fn checkpointed_empty_wal_passes_validation_and_is_not_touched() {
        let (state, db) = checkpointed_empty_wal_fixture();
        assert_eq!(
            fs::metadata(db.with_extension("sqlite-wal")).unwrap().len(),
            0
        );
        assert_eq!(
            fs::metadata(db.with_extension("sqlite-shm")).unwrap().len(),
            32_768
        );
        let shm = fs::read(db.with_extension("sqlite-shm")).unwrap();
        assert_eq!(u16::from_ne_bytes(shm[14..16].try_into().unwrap()), 0);
        let before = store_snapshot(state.path());
        let id = database_id(&db).unwrap();
        checked_files(&db, &id).unwrap();
        assert_eq!(store_snapshot(state.path()), before);
    }

    #[test]
    fn empty_wal_with_an_inconsistent_index_fails_closed_without_mutation() {
        for case in [
            "missing-shm",
            "empty-shm",
            "committed-frame",
            "wrong-page-size",
            "backfilled-frame",
            "backfill-attempted-frame",
        ] {
            let (state, db) = checkpointed_empty_wal_fixture();
            let shm = db.with_extension("sqlite-shm");
            match case {
                "missing-shm" => fs::remove_file(&shm).unwrap(),
                "empty-shm" => fs::write(&shm, b"").unwrap(),
                "committed-frame" | "wrong-page-size" => {
                    let mut bytes = fs::read(&shm).unwrap();
                    if case == "committed-frame" {
                        bytes[16..20].copy_from_slice(&1u32.to_ne_bytes());
                    } else {
                        bytes[14..16].copy_from_slice(&8_192u16.to_ne_bytes());
                    }
                    rewrite_shm_header(&mut bytes);
                    fs::write(&shm, bytes).unwrap();
                }
                "backfilled-frame" | "backfill-attempted-frame" => {
                    let offset = if case == "backfilled-frame" { 96 } else { 128 };
                    let mut bytes = fs::read(&shm).unwrap();
                    bytes[offset..offset + 4].copy_from_slice(&1u32.to_ne_bytes());
                    fs::write(&shm, bytes).unwrap();
                }
                _ => unreachable!(),
            }
            let before = store_snapshot(state.path());
            let id = database_id(&db).unwrap();
            assert!(checked_files(&db, &id).is_err(), "{case}");
            assert!(access(state.path(), id).check().is_err(), "{case}");
            assert_eq!(store_snapshot(state.path()), before, "{case}");
        }
    }

    #[test]
    fn wal_with_uncommitted_or_rolled_back_frames_passes_validation_without_mutation() {
        for rollback in [false, true] {
            let (state, db) = tail_wal_fixture(rollback);
            let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
            let scan = scan_wal(&wal).unwrap();
            assert!(scan.valid_frames > scan.mx_frame, "rollback={rollback}");
            let before = store_snapshot(state.path());
            let id = database_id(&db).unwrap();
            checked_files(&db, &id).unwrap();
            assert_eq!(store_snapshot(state.path()), before, "rollback={rollback}");
        }
    }

    #[test]
    fn restarted_commitless_wal_generation_passes_validation_without_mutation() {
        for rollback in [false, true] {
            let (state, db) = restarted_commitless_tail_wal_fixture(rollback);
            let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
            let scan = scan_wal(&wal).unwrap();
            assert!(scan.valid_frames > 0, "rollback={rollback}");
            assert_eq!(scan.mx_frame, 0, "rollback={rollback}");
            assert_eq!(scan.n_page, 0, "rollback={rollback}");
            let shm = fs::read(db.with_extension("sqlite-shm")).unwrap();
            assert_eq!(ne32(&shm, 16), 0, "rollback={rollback}");
            assert_ne!(ne32(&shm, 20), 0, "rollback={rollback}");
            let before = store_snapshot(state.path());
            let id = database_id(&db).unwrap();
            checked_files(&db, &id).unwrap();
            assert_eq!(store_snapshot(state.path()), before, "rollback={rollback}");
        }
    }

    #[test]
    fn multi_block_wal_index_passes_validation_without_mutation() {
        let (state, db) = wal_fixture_with_commits(4_070);
        let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
        let scan = scan_wal(&wal).unwrap();
        assert!(scan.mx_frame > 4062);
        assert!(fs::metadata(db.with_extension("sqlite-shm")).unwrap().len() >= 65_536);
        let before = store_snapshot(state.path());
        let id = database_id(&db).unwrap();
        checked_files(&db, &id).unwrap();
        assert_eq!(store_snapshot(state.path()), before);
    }

    #[test]
    fn restarted_wal_with_a_stale_tail_passes_validation_without_mutation() {
        let (state, db) = restarted_wal_fixture();
        let wal = fs::read(db.with_extension("sqlite-wal")).unwrap();
        let scan = scan_wal(&wal).unwrap();
        assert!(scan.valid_frames < scan.frame_count);
        assert!(scan.stale_tail);
        let before = store_snapshot(state.path());
        let id = database_id(&db).unwrap();
        checked_files(&db, &id).unwrap();
        assert_eq!(store_snapshot(state.path()), before);
    }

    #[test]
    fn missing_wal_side_files_fail_closed_without_creation() {
        for case in ["wal", "shm", "both"] {
            let (state, db) = wal_fixture();
            let wal = db.with_extension("sqlite-wal");
            let shm = db.with_extension("sqlite-shm");
            if case != "shm" {
                fs::remove_file(&wal).unwrap();
            }
            if case != "wal" {
                fs::remove_file(&shm).unwrap();
            }
            let before = store_snapshot(state.path());
            let id = database_id(&db).unwrap();
            assert!(checked_files(&db, &id).is_err(), "{case}");
            assert!(access(state.path(), id).check().is_err(), "{case}");
            assert_eq!(store_snapshot(state.path()), before, "{case}");
        }
    }

    #[test]
    fn incomplete_wal_side_files_fail_closed_without_mutation() {
        for case in [
            "empty",
            "truncated-wal",
            "truncated-shm",
            "invalid-tail-frame",
        ] {
            let (state, db) = wal_fixture();
            let wal = db.with_extension("sqlite-wal");
            let shm = db.with_extension("sqlite-shm");
            match case {
                "empty" => {
                    fs::write(&wal, b"").unwrap();
                    fs::write(&shm, b"").unwrap();
                }
                "truncated-wal" => {
                    let len = fs::metadata(&wal).unwrap().len();
                    fs::File::options()
                        .write(true)
                        .open(&wal)
                        .unwrap()
                        .set_len(len / 2)
                        .unwrap();
                }
                "truncated-shm" => {
                    fs::File::options()
                        .write(true)
                        .open(&shm)
                        .unwrap()
                        .set_len(100)
                        .unwrap();
                }
                "invalid-tail-frame" => {
                    let mut bytes = fs::read(&wal).unwrap();
                    let frame_size = 24 + be32(&bytes, 8) as usize;
                    let salt: [u8; 8] = bytes[16..24].try_into().unwrap();
                    let tail = bytes.len();
                    bytes.resize(tail + frame_size, 0);
                    bytes[tail + 8..tail + 16].copy_from_slice(&salt);
                    fs::write(&wal, bytes).unwrap();
                }
                _ => unreachable!(),
            }
            let before = store_snapshot(state.path());
            let id = database_id(&db).unwrap();
            assert!(checked_files(&db, &id).is_err(), "{case}");
            assert!(access(state.path(), id).check().is_err(), "{case}");
            assert_eq!(store_snapshot(state.path()), before, "{case}");
        }
    }

    #[test]
    fn wal_index_block_boundaries_match_sqlite_layout() {
        assert_eq!(wal_frame_block(1), 0);
        assert_eq!(wal_frame_block(4062), 0);
        assert_eq!(wal_frame_block(4063), 1);
        assert_eq!(wal_frame_block(8158), 1);
        assert_eq!(wal_frame_block(8159), 2);
    }

    #[test]
    fn missing_store_fails_closed_without_creation() {
        let state = tempfile::tempdir().unwrap();
        let coordination = state.path().join("coordination");
        fs::create_dir(&coordination).unwrap();
        mode(&coordination, 0o700);
        assert!(access(state.path(), "missing".into()).check().is_err());
        assert!(store_snapshot(state.path()).is_empty());
    }
}
