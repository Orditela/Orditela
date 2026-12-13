//! Append-only record log: one durable line per record, replayed at open.
//! A torn tail left by an interrupted write is truncated at recovery; a
//! malformed record inside the file is corruption and refuses the open.
//! Free-text fields travel lowercase-hex so every record is one line.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::{Error, Result};

/// A record log opened for append. The file is the source of truth; every
/// replayed state map is derived from its complete record lines.
pub(crate) struct Log {
    file: Option<File>,
}

/// Open `path`, returning the append handle and every complete record
/// line. A trailing partial line — evidence of a torn write — is
/// truncated; everything before it stays exactly as recorded. A file
/// that is not the family's UTF-8 record text is [`Error::Unsupported`].
pub(crate) fn open(path: &Path) -> Result<(Log, Vec<String>)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| Error::Store)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            Error::Unsupported
        } else {
            Error::Store
        }
    })?;
    let complete = match text.rfind('\n') {
        Some(end) => end + 1,
        None => 0,
    };
    let records: Vec<String> = text[..complete].lines().map(str::to_owned).collect();
    if complete < text.len() {
        file.set_len(complete as u64)
            .and_then(|()| file.sync_data())
            .map_err(|_| Error::Store)?;
    }
    file.seek(SeekFrom::End(0)).map_err(|_| Error::Store)?;
    Ok((Log { file: Some(file) }, records))
}

impl Log {
    pub(crate) fn ensure_usable(&self) -> Result<()> {
        self.file.as_ref().map(|_| ()).ok_or(Error::Store)
    }

    /// Write one record and flush it to stable storage. The caller mutates
    /// its replayed state only after this returns: the log records first.
    pub(crate) fn append(&mut self, record: &str) -> Result<()> {
        debug_assert!(!record.contains('\n'));
        // After a partial write or uncertain fsync, only replay can tell
        // whether this record committed. Never append behind a torn tail.
        let mut file = self.file.take().ok_or(Error::Store)?;
        file.write_all(record.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_data())
            .map_err(|_| Error::Store)?;
        self.file = Some(file);
        Ok(())
    }
}

/// Lowercase hex for free-text record fields: whitespace-free on the wire.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The inverse of [`hex_encode`]; anything malformed is `None`.
pub(crate) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

/// Hex encoding for UTF-8 text fields.
pub(crate) fn hex_str(text: &str) -> String {
    hex_encode(text.as_bytes())
}

/// Hex decoding for UTF-8 text fields; anything malformed is `None`.
pub(crate) fn unhex(text: &str) -> Option<String> {
    String::from_utf8(hex_decode(text)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_append_requires_replay_before_writing_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.log");
        std::fs::write(&path, "complete\npartial").unwrap();
        let mut broken = Log {
            file: Some(File::open(&path).unwrap()),
        };
        assert!(broken.append("next").is_err());
        assert!(broken.ensure_usable().is_err());
        let (mut log, records) = open(&path).unwrap();
        assert_eq!(records, ["complete"]);
        log.append("next").unwrap();
        assert_eq!(open(&path).unwrap().1, ["complete", "next"]);
    }
}
