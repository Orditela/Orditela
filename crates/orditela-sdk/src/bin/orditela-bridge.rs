//! `orditela-bridge`: the local-IPC half of the non-Rust SDKs. A Go,
//! Dart or TypeScript SDK spawns this executable and speaks a
//! hex-encoded line protocol over stdio; the bridge admits the
//! application's [`CapManifest`], mounts the handlers it registers,
//! and relays every routed perform to the client for adjudication.
//! Wire protocol (all `hex` fields are lowercase-hex UTF-8):
//!
//! ```text
//! ADMIT <hex-manifest-text>              -> OK | ERR <why>
//! ADP <hex-socket-path>                  -> OK | ERR <why>    (unix)
//! MOUNT <hex-name> <mask-hex>            -> OK | ERR <why>
//! PERFORM <run> <attempt> <kind> <hex>   -> SETTLED <hex> | DENIED
//!                                        | YIELDED <reason> | INDOUBT | ERR <why>
//! SPANS                                  -> SPAN ...* END
//! MANIFEST                               -> the admitted manifest document
//! QUIT                                   -> END
//!
//! During PERFORM the bridge relays to the registered handler:
//!   DISPATCH <dseq> <hex-name> <kind> <hex-payload>
//!   reply: SETTLE <dseq> <hex-outcome> | DENY <dseq>
//!          | YIELD <dseq> <reason> <wake> <rev|- > <hex-continuation>
//! ```
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use orditela_core::{Disposition, Effect, WakeCondition, YieldReason};
use orditela_sdk::{Answer, App, Fault, kind_from_tag, kind_tag, reason_tag};
use orditela_shell::{CapManifest, cap::hex_decode, cap::hex_encode};

/// The shared stdio link: the request loop reads commands; a mounted
/// handler writes its `DISPATCH` and blocks on the client's reply on
/// the same stream — at most one dispatch is in flight.
struct Link {
    input: std::io::Stdin,
    output: std::io::Stdout,
}

impl Link {
    fn line(&self) -> std::io::Result<Option<String>> {
        let mut line = String::new();
        match self.input.lock().read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(line)),
            Err(error) => Err(error),
        }
    }

    fn emit(&self, line: &str) -> std::io::Result<()> {
        let mut output = self.output.lock();
        output.write_all(line.as_bytes())?;
        output.write_all(b"\n")?;
        output.flush()
    }
}

fn hex(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    hex_decode(text).ok_or_else(|| "bad hex".to_owned())
}

fn reason_from(tag: &str) -> Option<YieldReason> {
    match tag {
        "approval" => Some(YieldReason::Approval),
        "quota" => Some(YieldReason::Quota),
        "artifact" => Some(YieldReason::Artifact),
        "deadline" => Some(YieldReason::Deadline),
        _ => None,
    }
}

fn wake_from(tag: &str, rev: i64) -> Option<WakeCondition> {
    match tag {
        "approval" => Some(WakeCondition::ApprovalGranted),
        "quota" => Some(WakeCondition::QuotaAvailable),
        "artifact" => Some(WakeCondition::ArtifactPublished(rev)),
        "deadline" => Some(WakeCondition::DeadlineReached),
        _ => None,
    }
}

fn main() {
    let link = Arc::new(Mutex::new(Link {
        input: std::io::stdin(),
        output: std::io::stdout(),
    }));
    let dseq = Arc::new(AtomicU64::new(0));
    let mut app: Option<App<std::io::Error>> = None;
    loop {
        let line = match link.lock().unwrap().line() {
            Ok(Some(line)) => line,
            _ => return,
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        let reply = match parts.as_slice() {
            ["ADMIT", document] => match unhex(document)
                .and_then(|bytes| {
                    String::from_utf8(bytes).map_err(|_| "manifest is not UTF-8".to_owned())
                })
                .and_then(|text| CapManifest::parse(&text).map_err(|error| error.to_string()))
            {
                Ok(manifest) => {
                    app = Some(App::admit(manifest, 64));
                    "OK".to_owned()
                }
                Err(why) => format!("ERR {why}"),
            },
            #[cfg(any(unix, windows))]
            ["ADP", path] => match &mut app {
                Some(app) => match unhex(path).and_then(|bytes| {
                    String::from_utf8(bytes).map_err(|_| "path is not UTF-8".to_owned())
                }) {
                    Ok(path) => match app.adp(std::path::Path::new(&path)) {
                        Ok(()) => "OK".to_owned(),
                        Err(error) => format!("ERR {error}"),
                    },
                    Err(why) => format!("ERR {why}"),
                },
                None => "ERR not-admitted".to_owned(),
            },
            #[cfg(not(any(unix, windows)))]
            ["ADP", _path] => "ERR unsupported".to_owned(),
            ["MOUNT", name, mask] => match &mut app {
                Some(app) => {
                    let name = match unhex(name).and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|_| "name is not UTF-8".to_owned())
                    }) {
                        Ok(name) => name,
                        Err(why) => {
                            let _ = link.lock().unwrap().emit(&format!("ERR {why}"));
                            continue;
                        }
                    };
                    let Ok(mask) = u64::from_str_radix(mask, 16) else {
                        let _ = link.lock().unwrap().emit("ERR bad-mask");
                        continue;
                    };
                    let link2 = link.clone();
                    let dseq2 = dseq.clone();
                    let mount_name = name.clone();
                    match app.mount(&name, mask, move |perform| {
                        dispatch(&link2, &dseq2, &mount_name, perform)
                    }) {
                        Ok(()) => "OK".to_owned(),
                        Err(refusal) => format!("ERR {refusal}"),
                    }
                }
                None => "ERR not-admitted".to_owned(),
            },
            ["PERFORM", run, attempt, kind, payload] => match &mut app {
                Some(app) => {
                    let (Ok(run), Ok(attempt), Some(kind), Ok(payload)) = (
                        run.parse(),
                        attempt.parse(),
                        kind_from_tag(kind),
                        unhex(payload),
                    ) else {
                        let _ = link.lock().unwrap().emit("ERR bad-perform");
                        continue;
                    };
                    match app.perform(run, attempt, kind, payload) {
                        Ok(Disposition::Dispatched(Effect::Settled(receipt))) => {
                            format!("SETTLED {}", hex(&receipt.outcome))
                        }
                        Ok(Disposition::Dispatched(Effect::InDoubt(_))) => "INDOUBT".to_owned(),
                        Ok(Disposition::Dispatched(Effect::Unsent)) | Ok(Disposition::Denied) => {
                            "DENIED".to_owned()
                        }
                        Ok(Disposition::Yielded(reason, _, _)) => {
                            format!("YIELDED {}", reason_tag(reason))
                        }
                        Err(Fault::Route) => "ERR no-route".to_owned(),
                        Err(Fault::Handler(error)) => format!("ERR {error}"),
                    }
                }
                None => "ERR not-admitted".to_owned(),
            },
            ["SPANS"] => match &app {
                Some(app) => {
                    let mut out = String::new();
                    for span in app.shared().spans.lock().unwrap().spans() {
                        out.push_str(&span.encode());
                        out.push('\n');
                    }
                    out.push_str("END");
                    out
                }
                None => "ERR not-admitted".to_owned(),
            },
            ["MANIFEST"] => match &app {
                Some(app) => {
                    let mut out = app.manifest().render();
                    out.push_str("END");
                    out
                }
                None => "ERR not-admitted".to_owned(),
            },
            ["QUIT"] => {
                let _ = link.lock().unwrap().emit("END");
                return;
            }
            _ => "ERR unknown-command".to_owned(),
        };
        if link.lock().unwrap().emit(&reply).is_err() {
            return;
        }
    }
}

fn dispatch(
    link: &Arc<Mutex<Link>>,
    dseq: &Arc<AtomicU64>,
    name: &str,
    perform: &orditela_core::Perform<Vec<u8>>,
) -> std::io::Result<Answer> {
    let seq = dseq.fetch_add(1, Ordering::SeqCst);
    let link = link.lock().unwrap();
    link.emit(&format!(
        "DISPATCH {seq} {} {} {}",
        hex(name.as_bytes()),
        kind_tag(perform.kind),
        hex(&perform.payload),
    ))?;
    // The protocol is strictly one request, one reply: a mounted
    // dispatch waits for exactly the client's adjudication line.
    let line = match link.line()? {
        Some(line) => line,
        None => return Err(std::io::Error::other("bridge client closed")),
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["SETTLE", at, outcome] if at.parse::<u64>() == Ok(seq) => {
            let outcome = unhex(outcome).map_err(std::io::Error::other)?;
            Ok(Answer::Settle(outcome))
        }
        ["DENY", at] if at.parse::<u64>() == Ok(seq) => Ok(Answer::Deny),
        ["YIELD", at, reason, wake, rev, continuation] if at.parse::<u64>() == Ok(seq) => {
            let rev = rev.parse().unwrap_or(0);
            reason_from(reason)
                .zip(wake_from(wake, rev))
                .and_then(|(reason, wake)| {
                    unhex(continuation)
                        .ok()
                        .map(|bytes| Answer::Yield(reason, wake, bytes))
                })
                .ok_or_else(|| std::io::Error::other("bad yield reply"))
        }
        _ => Err(std::io::Error::other("unexpected bridge reply")),
    }
}
