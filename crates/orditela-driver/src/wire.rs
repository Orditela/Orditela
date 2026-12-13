//! The negotiated local driver wire contract. Two dialects carry the
//! identical message model: a text `line` protocol (one message per line,
//! free-form fields lowercase-hex) and a length-prefixed `binary`
//! protocol. Everything on the wire is a scalar or a byte string — no
//! host-internal credential, permit, capability handle or ledger row is
//! representable here. The domain locator never crosses either: one
//! driver session serves one authority domain.
use std::io::{self, BufRead, Write};

/// Requests the host may send to a driver child.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// Offer the protocol version range and required capabilities.
    Hello {
        min: u16,
        max: u16,
        caps: Vec<String>,
    },
    /// Perform one identified effect.
    Perform {
        run: i64,
        attempt: i64,
        ordinal: i64,
        kind: String,
        payload: Vec<u8>,
    },
    /// Read-only outcome lookup for an in-doubt effect.
    Lookup {
        run: i64,
        attempt: i64,
        ordinal: i64,
    },
}

/// Replies a driver child may send to the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Accept the contract: the chosen version and honored capabilities.
    Welcome { version: u16, caps: Vec<String> },
    /// Refuse the contract before any side effect.
    Refuse { code: u16 },
    /// First-hand outcome for the identified effect.
    Done {
        run: i64,
        attempt: i64,
        ordinal: i64,
        outcome: Vec<u8>,
    },
    /// The child stopped without a provable outcome; `code` is its own
    /// terminal reason vocabulary and is never read as success.
    Stop { code: u16 },
    /// A recorded receipt exists for the identified effect.
    Receipt {
        run: i64,
        attempt: i64,
        ordinal: i64,
        outcome: Vec<u8>,
    },
    /// No receipt exists for the identified effect.
    Miss {
        run: i64,
        attempt: i64,
        ordinal: i64,
    },
}

/// One wire dialect: how requests are framed and replies parsed. The
/// negotiated semantics are identical across dialects.
pub trait Wire {
    /// The protocol name selecting this dialect on the wire.
    const NAME: &'static str;
    /// The only protocol version this implementation speaks.
    const VERSION: u16;

    /// Encode and write one request.
    fn write_request(write: &mut impl Write, request: &Request) -> io::Result<()>;
    /// Read one request; `Ok(None)` is a clean end of stream.
    fn read_request(read: &mut impl BufRead) -> io::Result<Option<Request>>;
    /// Encode and write one reply.
    fn write_reply(write: &mut impl Write, reply: &Reply) -> io::Result<()>;
    /// Read one reply; `Ok(None)` is a clean end of stream.
    fn read_reply(read: &mut impl BufRead) -> io::Result<Option<Reply>>;
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if text == "-" {
        return Some(Vec::new());
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn hex_field(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_owned()
    } else {
        hex_encode(bytes)
    }
}

fn utf8(text: &str) -> Option<String> {
    String::from_utf8(hex_decode(text)?).ok()
}

fn caps_field(caps: &[String]) -> String {
    if caps.is_empty() {
        "-".to_owned()
    } else {
        caps.join(",")
    }
}

fn parse_caps(field: &str) -> Option<Vec<String>> {
    if field == "-" {
        return Some(Vec::new());
    }
    Some(field.split(',').map(str::to_owned).collect())
}

fn parse_i64(field: &str) -> Option<i64> {
    field.parse::<i64>().ok()
}

fn parse_u16(field: &str) -> Option<u16> {
    field.parse::<u16>().ok()
}

fn line_of(read: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut line = String::new();
    match read.read_line(&mut line) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(line.trim_end_matches(['\n', '\r']).to_owned())),
        Err(error) => Err(error),
    }
}

/// The text `line` dialect: `TAG field field …\n`, one message per line.
pub struct Line;

impl Wire for Line {
    const NAME: &'static str = "line";
    const VERSION: u16 = 1;

    fn write_request(write: &mut impl Write, request: &Request) -> io::Result<()> {
        let line = match request {
            Request::Hello { min, max, caps } => format!("HELLO {min} {max} {}", caps_field(caps)),
            Request::Perform {
                run,
                attempt,
                ordinal,
                kind,
                payload,
            } => format!(
                "PERFORM {run} {attempt} {ordinal} {} {}",
                hex_field(kind.as_bytes()),
                hex_field(payload),
            ),
            Request::Lookup {
                run,
                attempt,
                ordinal,
            } => format!("LOOKUP {run} {attempt} {ordinal}"),
        };
        write.write_all(line.as_bytes())?;
        write.write_all(b"\n")
    }

    fn read_request(read: &mut impl BufRead) -> io::Result<Option<Request>> {
        let Some(line) = line_of(read)? else {
            return Ok(None);
        };
        let parts: Vec<&str> = line.split(' ').collect();
        Ok(Some(match parts.as_slice() {
            ["HELLO", min, max, caps] => Request::Hello {
                min: parse_u16(min).ok_or_else(|| invalid("hello min"))?,
                max: parse_u16(max).ok_or_else(|| invalid("hello max"))?,
                caps: parse_caps(caps).ok_or_else(|| invalid("hello caps"))?,
            },
            ["PERFORM", run, attempt, ordinal, kind, payload] => Request::Perform {
                run: parse_i64(run).ok_or_else(|| invalid("perform run"))?,
                attempt: parse_i64(attempt).ok_or_else(|| invalid("perform attempt"))?,
                ordinal: parse_i64(ordinal).ok_or_else(|| invalid("perform ordinal"))?,
                kind: utf8(kind).ok_or_else(|| invalid("perform kind"))?,
                payload: hex_decode(payload).ok_or_else(|| invalid("perform payload"))?,
            },
            ["LOOKUP", run, attempt, ordinal] => Request::Lookup {
                run: parse_i64(run).ok_or_else(|| invalid("lookup run"))?,
                attempt: parse_i64(attempt).ok_or_else(|| invalid("lookup attempt"))?,
                ordinal: parse_i64(ordinal).ok_or_else(|| invalid("lookup ordinal"))?,
            },
            _ => return Err(invalid("unknown request")),
        }))
    }

    fn write_reply(write: &mut impl Write, reply: &Reply) -> io::Result<()> {
        let line = match reply {
            Reply::Welcome { version, caps } => {
                format!("WELCOME {version} {}", caps_field(caps))
            }
            Reply::Refuse { code } => format!("REFUSE {code}"),
            Reply::Done {
                run,
                attempt,
                ordinal,
                outcome,
            } => format!("DONE {run} {attempt} {ordinal} {}", hex_field(outcome)),
            Reply::Stop { code } => format!("STOP {code}"),
            Reply::Receipt {
                run,
                attempt,
                ordinal,
                outcome,
            } => format!("RECEIPT {run} {attempt} {ordinal} {}", hex_field(outcome)),
            Reply::Miss {
                run,
                attempt,
                ordinal,
            } => format!("MISS {run} {attempt} {ordinal}"),
        };
        write.write_all(line.as_bytes())?;
        write.write_all(b"\n")
    }

    fn read_reply(read: &mut impl BufRead) -> io::Result<Option<Reply>> {
        let Some(line) = line_of(read)? else {
            return Ok(None);
        };
        let parts: Vec<&str> = line.split(' ').collect();
        Ok(Some(match parts.as_slice() {
            ["WELCOME", version, caps] => Reply::Welcome {
                version: parse_u16(version).ok_or_else(|| invalid("welcome version"))?,
                caps: parse_caps(caps).ok_or_else(|| invalid("welcome caps"))?,
            },
            ["REFUSE", code] => Reply::Refuse {
                code: parse_u16(code).ok_or_else(|| invalid("refuse code"))?,
            },
            ["DONE", run, attempt, ordinal, outcome] => Reply::Done {
                run: parse_i64(run).ok_or_else(|| invalid("done run"))?,
                attempt: parse_i64(attempt).ok_or_else(|| invalid("done attempt"))?,
                ordinal: parse_i64(ordinal).ok_or_else(|| invalid("done ordinal"))?,
                outcome: hex_decode(outcome).ok_or_else(|| invalid("done outcome"))?,
            },
            ["STOP", code] => Reply::Stop {
                code: parse_u16(code).ok_or_else(|| invalid("stop code"))?,
            },
            ["RECEIPT", run, attempt, ordinal, outcome] => Reply::Receipt {
                run: parse_i64(run).ok_or_else(|| invalid("receipt run"))?,
                attempt: parse_i64(attempt).ok_or_else(|| invalid("receipt attempt"))?,
                ordinal: parse_i64(ordinal).ok_or_else(|| invalid("receipt ordinal"))?,
                outcome: hex_decode(outcome).ok_or_else(|| invalid("receipt outcome"))?,
            },
            ["MISS", run, attempt, ordinal] => Reply::Miss {
                run: parse_i64(run).ok_or_else(|| invalid("miss run"))?,
                attempt: parse_i64(attempt).ok_or_else(|| invalid("miss attempt"))?,
                ordinal: parse_i64(ordinal).ok_or_else(|| invalid("miss ordinal"))?,
            },
            _ => return Err(invalid("unknown reply")),
        }))
    }
}

const TAG_HELLO: u8 = 0x01;
const TAG_WELCOME: u8 = 0x02;
const TAG_REFUSE: u8 = 0x03;
const TAG_PERFORM: u8 = 0x10;
const TAG_DONE: u8 = 0x11;
const TAG_STOP: u8 = 0x12;
const TAG_LOOKUP: u8 = 0x13;
const TAG_RECEIPT: u8 = 0x14;
const TAG_MISS: u8 = 0x15;

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, text: &str) {
    put_u16(out, text.len() as u16);
    out.extend_from_slice(text.as_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let slice = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<String> {
        let len = self.u16()? as usize;
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        Some(self.take(len)?.to_vec())
    }

    fn caps(&mut self) -> Option<Vec<String>> {
        let count = self.u16()? as usize;
        (0..count).map(|_| self.string()).collect()
    }

    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

/// The `(run, attempt, ordinal)` identity triple carried by effect frames.
fn triple(cursor: &mut Cursor<'_>) -> Option<(i64, i64, i64)> {
    Some((cursor.i64()?, cursor.i64()?, cursor.i64()?))
}

/// The length-prefixed `binary` dialect: `[u32be len][tag u8][fields]`.
pub struct Binary;

impl Binary {
    fn frame(body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(4 + body.len());
        put_u32(&mut frame, body.len() as u32);
        frame.extend_from_slice(body);
        frame
    }

    fn body_request(request: &Request) -> Vec<u8> {
        let mut body = Vec::new();
        match request {
            Request::Hello { min, max, caps } => {
                body.push(TAG_HELLO);
                put_u16(&mut body, *min);
                put_u16(&mut body, *max);
                put_u16(&mut body, caps.len() as u16);
                for cap in caps {
                    put_str(&mut body, cap);
                }
            }
            Request::Perform {
                run,
                attempt,
                ordinal,
                kind,
                payload,
            } => {
                body.push(TAG_PERFORM);
                put_i64(&mut body, *run);
                put_i64(&mut body, *attempt);
                put_i64(&mut body, *ordinal);
                put_str(&mut body, kind);
                put_bytes(&mut body, payload);
            }
            Request::Lookup {
                run,
                attempt,
                ordinal,
            } => {
                body.push(TAG_LOOKUP);
                put_i64(&mut body, *run);
                put_i64(&mut body, *attempt);
                put_i64(&mut body, *ordinal);
            }
        }
        body
    }

    fn body_reply(reply: &Reply) -> Vec<u8> {
        let mut body = Vec::new();
        match reply {
            Reply::Welcome { version, caps } => {
                body.push(TAG_WELCOME);
                put_u16(&mut body, *version);
                put_u16(&mut body, caps.len() as u16);
                for cap in caps {
                    put_str(&mut body, cap);
                }
            }
            Reply::Refuse { code } => {
                body.push(TAG_REFUSE);
                put_u16(&mut body, *code);
            }
            Reply::Done {
                run,
                attempt,
                ordinal,
                outcome,
            } => {
                body.push(TAG_DONE);
                put_i64(&mut body, *run);
                put_i64(&mut body, *attempt);
                put_i64(&mut body, *ordinal);
                put_bytes(&mut body, outcome);
            }
            Reply::Stop { code } => {
                body.push(TAG_STOP);
                put_u16(&mut body, *code);
            }
            Reply::Receipt {
                run,
                attempt,
                ordinal,
                outcome,
            } => {
                body.push(TAG_RECEIPT);
                put_i64(&mut body, *run);
                put_i64(&mut body, *attempt);
                put_i64(&mut body, *ordinal);
                put_bytes(&mut body, outcome);
            }
            Reply::Miss {
                run,
                attempt,
                ordinal,
            } => {
                body.push(TAG_MISS);
                put_i64(&mut body, *run);
                put_i64(&mut body, *attempt);
                put_i64(&mut body, *ordinal);
            }
        }
        body
    }

    fn frame_of(read: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        match read.read_exact(&mut len) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len > 1 << 20 {
            return Err(invalid("oversized frame"));
        }
        let mut body = vec![0u8; len];
        read.read_exact(&mut body)?;
        Ok(Some(body))
    }
}

impl Wire for Binary {
    const NAME: &'static str = "binary";
    const VERSION: u16 = 1;

    fn write_request(write: &mut impl Write, request: &Request) -> io::Result<()> {
        write.write_all(&Self::frame(&Self::body_request(request)))
    }

    fn read_request(read: &mut impl BufRead) -> io::Result<Option<Request>> {
        let Some(body) = Self::frame_of(read)? else {
            return Ok(None);
        };
        let mut cursor = Cursor {
            bytes: &body,
            at: 0,
        };
        let request = (|| -> Option<Request> {
            Some(match cursor.u8()? {
                TAG_HELLO => Request::Hello {
                    min: cursor.u16()?,
                    max: cursor.u16()?,
                    caps: cursor.caps()?,
                },
                TAG_PERFORM => Request::Perform {
                    run: cursor.i64()?,
                    attempt: cursor.i64()?,
                    ordinal: cursor.i64()?,
                    kind: cursor.string()?,
                    payload: cursor.bytes()?,
                },
                TAG_LOOKUP => Request::Lookup {
                    run: cursor.i64()?,
                    attempt: cursor.i64()?,
                    ordinal: cursor.i64()?,
                },
                _ => return None,
            })
        })();
        match request {
            Some(request) if cursor.done() => Ok(Some(request)),
            _ => Err(invalid("unknown request")),
        }
    }

    fn write_reply(write: &mut impl Write, reply: &Reply) -> io::Result<()> {
        write.write_all(&Self::frame(&Self::body_reply(reply)))
    }

    fn read_reply(read: &mut impl BufRead) -> io::Result<Option<Reply>> {
        let Some(body) = Self::frame_of(read)? else {
            return Ok(None);
        };
        let mut cursor = Cursor {
            bytes: &body,
            at: 0,
        };
        let reply = (|| -> Option<Reply> {
            Some(match cursor.u8()? {
                TAG_WELCOME => Reply::Welcome {
                    version: cursor.u16()?,
                    caps: cursor.caps()?,
                },
                TAG_REFUSE => Reply::Refuse {
                    code: cursor.u16()?,
                },
                TAG_DONE => {
                    let (run, attempt, ordinal) = triple(&mut cursor)?;
                    Reply::Done {
                        run,
                        attempt,
                        ordinal,
                        outcome: cursor.bytes()?,
                    }
                }
                TAG_STOP => Reply::Stop {
                    code: cursor.u16()?,
                },
                TAG_RECEIPT => {
                    let (run, attempt, ordinal) = triple(&mut cursor)?;
                    Reply::Receipt {
                        run,
                        attempt,
                        ordinal,
                        outcome: cursor.bytes()?,
                    }
                }
                TAG_MISS => {
                    let (run, attempt, ordinal) = triple(&mut cursor)?;
                    Reply::Miss {
                        run,
                        attempt,
                        ordinal,
                    }
                }
                _ => return None,
            })
        })();
        match reply {
            Some(reply) if cursor.done() => Ok(Some(reply)),
            _ => Err(invalid("unknown reply")),
        }
    }
}
