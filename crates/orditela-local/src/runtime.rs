use std::io;

use orditela_sdk::runtime::Store;
use rusqlite::{OptionalExtension, params};

use crate::{Error, LocalHost};

fn storage_error(_: rusqlite::Error) -> io::Error {
    io::Error::other(Error::Store)
}

impl Store for LocalHost {
    fn load(&self, key: &str) -> io::Result<(u64, Vec<u8>)> {
        let cell = self
            .journal
            .conn
            .query_row(
                "SELECT revision, value FROM runtime_cells WHERE key = ?1",
                [key],
                |row| Ok((u64::from_be_bytes(row.get(0)?), row.get(1)?)),
            )
            .optional()
            .map_err(storage_error)?;
        match cell {
            None => Ok((0, Vec::new())),
            Some((0, _)) => Err(io::Error::other(Error::Store)),
            Some(cell) => Ok(cell),
        }
    }

    fn compare_exchange(&mut self, key: &str, expected: u64, next: &[u8]) -> io::Result<bool> {
        if expected == u64::MAX {
            return if self.load(key)?.0 == expected {
                Err(io::Error::other(Error::Store))
            } else {
                Ok(false)
            };
        }
        // A single conditional statement commits the entire cell. Use bytes
        // for revisions because SQLite INTEGER cannot represent every u64.
        let revision = (expected + 1).to_be_bytes();
        let conn = &self.journal.conn;
        let changed = if expected == 0 {
            conn.execute(
                "INSERT INTO runtime_cells(key, revision, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO NOTHING",
                params![key, revision, next],
            )
        } else {
            conn.execute(
                "UPDATE runtime_cells SET revision = ?2, value = ?3
                 WHERE key = ?1 AND revision = ?4",
                params![key, revision, next, expected.to_be_bytes()],
            )
        };
        changed.map(|count| count == 1).map_err(storage_error)
    }
}
