use std::io;

use orditela_sdk::runtime::Store;

use crate::{Broker, Error, HeadlessHost, Result, wal};

impl Broker {
    fn revision(&self, key: &str) -> u64 {
        self.cells.get(key).map_or(0, |cell| cell.0)
    }

    pub(super) fn replay_cell(&mut self, key: &str, revision: &str, value: &str) -> Result<()> {
        let key = wal::unhex(key).ok_or(Error::Store)?;
        let revision = revision.parse::<u64>().map_err(|_| Error::Store)?;
        if self.revision(&key).checked_add(1) != Some(revision) {
            return Err(Error::Store);
        }
        let value = wal::hex_decode(value).ok_or(Error::Store)?;
        self.cells.insert(key, (revision, value));
        Ok(())
    }
}

impl Store for HeadlessHost {
    fn load(&self, key: &str) -> io::Result<(u64, Vec<u8>)> {
        self.broker.log.ensure_usable().map_err(io::Error::other)?;
        Ok(self.broker.cells.get(key).cloned().unwrap_or_default())
    }

    fn compare_exchange(&mut self, key: &str, expected: u64, next: &[u8]) -> io::Result<bool> {
        let broker = &mut self.broker;
        broker.log.ensure_usable().map_err(io::Error::other)?;
        if broker.revision(key) != expected {
            return Ok(false);
        }
        let revision = expected
            .checked_add(1)
            .ok_or_else(|| io::Error::other(Error::Store))?;
        broker
            .record(&format!(
                "sdk1 {} {revision} {}",
                wal::hex_str(key),
                wal::hex_encode(next)
            ))
            .map_err(io::Error::other)?;
        broker
            .cells
            .insert(key.to_owned(), (revision, next.to_vec()));
        Ok(true)
    }
}
