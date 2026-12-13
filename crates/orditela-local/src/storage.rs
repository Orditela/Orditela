//! Shared SQLite header identification for the journal and artifact stores.
//! A store is recognized by `(PRAGMA application_id, PRAGMA user_version)`;
//! anything else refuses before mutation. The compatibility matrix is
//! deliberately small: this binary reads every store at versions
//! `1..=CURRENT_VERSION`, upgrades older stores additively inside the
//! opening transaction, and refuses newer or foreign headers before any
//! change — an older binary reciprocally refuses a newer store, which is
//! the rollback-compatible failure mode.
use rusqlite::Connection;

use crate::{Error, Result};

/// `application_id` identifying the run journal's schema family.
pub(crate) const JOURNAL_APP: i64 = 0x4f52444a;
/// `application_id` identifying the artifact store's schema family.
pub(crate) const ARTIFACT_APP: i64 = 0x4f524441;

/// The schema version this binary writes. Older supported versions are
/// upgraded additively; anything newer refuses before mutation.
pub(crate) const CURRENT_VERSION: i64 = 2;

/// Ordered additive migrations; `migration(from)` upgrades
/// `from → from+1`. Every step is additive only — no row, table or
/// committed value an older version wrote is ever rewritten or dropped.
fn migration(from: i64) -> Option<&'static str> {
    match from {
        // v1 → v2: the schema-migration ledger, recording which upgrade
        // steps this store has absorbed.
        1 => Some(
            "CREATE TABLE schema_migrations (
                 version INTEGER PRIMARY KEY,
                 applied_at TEXT NOT NULL
             );
             INSERT INTO schema_migrations (version, applied_at)
             VALUES (2, datetime('now'));",
        ),
        _ => None,
    }
}

/// Apply every additive step from `version` to `CURRENT_VERSION` inside
/// the caller's transaction. A missing step refuses before mutation.
fn upgrade(conn: &Connection, mut version: i64) -> Result<()> {
    while version < CURRENT_VERSION {
        let sql = migration(version).ok_or(Error::Unsupported)?;
        conn.execute_batch(sql)?;
        version += 1;
        conn.execute_batch(&format!("PRAGMA user_version = {version}"))?;
    }
    Ok(())
}

fn header(conn: &Connection) -> Result<(i64, i64)> {
    let application_id: i64 = conn.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok((application_id, user_version))
}

/// Require the `(application_id, user_version)` header for `expected_app`
/// at any supported version — reads are additive-tolerant across
/// `1..=CURRENT_VERSION`; anything else is [`Error::Unsupported`].
pub(crate) fn ensure_header(conn: &Connection, expected_app: i64) -> Result<()> {
    let (application_id, user_version) = header(conn)?;
    if application_id == expected_app && (1..=CURRENT_VERSION).contains(&user_version) {
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}

/// Verify the writable-store header inside the caller's transaction.
/// `(expected_app, CURRENT_VERSION)` passes unchanged; an older supported
/// version is upgraded additively right there; `(0, 0)` is admitted only
/// when the database holds no schema objects at all and initializes at
/// `CURRENT_VERSION`; every other shape refuses before any change.
/// Returns whether a fresh header was initialized.
pub(crate) fn ensure_writable(conn: &Connection, expected_app: i64) -> Result<bool> {
    let (application_id, user_version) = header(conn)?;
    if application_id == expected_app {
        return match user_version {
            version if version == CURRENT_VERSION => Ok(false),
            version if (1..CURRENT_VERSION).contains(&version) => {
                upgrade(conn, version)?;
                Ok(false)
            }
            _ => Err(Error::Unsupported),
        };
    }
    if application_id != 0 || user_version != 0 {
        return Err(Error::Unsupported);
    }
    let empty: bool = conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
        [],
        |row| row.get(0),
    )?;
    if !empty {
        return Err(Error::Unsupported);
    }
    conn.execute_batch(&format!("PRAGMA application_id = {expected_app}"))?;
    upgrade(conn, 1)?;
    Ok(true)
}
