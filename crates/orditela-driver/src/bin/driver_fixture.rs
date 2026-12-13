//! A standalone native driver executable for the conformance tests. The
//! parent exports `ORDITELA_DRIVER_FIXTURE=<proto>:<mode>:<dir>`; the
//! child honors the negotiated contract in its dialect, commits an
//! external file write per performed effect, keeps its own receipt log
//! and answers lookups read-only. Modes exercise refusal, version and
//! capability mismatches, lost replies, unknown stop reasons and
//! mismatched receipt identities.
use std::io::{BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use orditela_driver::wire::{Binary, Line, Reply, Request, Wire};

fn append(dir: &Path, name: &str, line: &str) {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(name))
        .unwrap();
    file.write_all(line.as_bytes()).unwrap();
    file.write_all(b"\n").unwrap();
    file.sync_data().unwrap();
}

fn serve<W: Wire>(mode: &str, dir: &Path) {
    let stdin = std::io::stdin();
    let mut input = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut output = BufWriter::new(stdout.lock());

    while let Ok(Some(request)) = W::read_request(&mut input) {
        match request {
            Request::Hello { caps, .. } => {
                let reply = match mode {
                    "refuse" => Reply::Refuse { code: 1 },
                    "v2" => Reply::Welcome {
                        version: 2,
                        caps: caps.clone(),
                    },
                    "partial" => Reply::Welcome {
                        version: W::VERSION,
                        caps: vec!["execute".to_owned()],
                    },
                    _ => Reply::Welcome {
                        version: W::VERSION,
                        caps,
                    },
                };
                W::write_reply(&mut output, &reply).unwrap();
                output.flush().unwrap();
                if mode == "refuse" {
                    std::process::exit(7);
                }
            }
            Request::Perform {
                run,
                attempt,
                ordinal,
                ..
            } => {
                // The external effect commits before any reply leaves.
                append(dir, "writes.log", "1");
                append(
                    dir,
                    "receipts.log",
                    &format!("{run} {attempt} {ordinal} committed"),
                );
                match mode {
                    "lost" => std::process::exit(3),
                    "unknown-stop" => {
                        W::write_reply(&mut output, &Reply::Stop { code: 0x99 }).unwrap();
                        output.flush().unwrap();
                        std::process::exit(5);
                    }
                    "wrong-id" => {
                        W::write_reply(
                            &mut output,
                            &Reply::Done {
                                run: run + 999,
                                attempt,
                                ordinal,
                                outcome: b"committed".to_vec(),
                            },
                        )
                        .unwrap();
                        output.flush().unwrap();
                    }
                    _ => {
                        W::write_reply(
                            &mut output,
                            &Reply::Done {
                                run,
                                attempt,
                                ordinal,
                                outcome: b"committed".to_vec(),
                            },
                        )
                        .unwrap();
                        output.flush().unwrap();
                    }
                }
            }
            Request::Lookup {
                run,
                attempt,
                ordinal,
            } => {
                let found = std::fs::read_to_string(dir.join("receipts.log"))
                    .unwrap_or_default()
                    .lines()
                    .any(|line| line == format!("{run} {attempt} {ordinal} committed"));
                let reply = if found {
                    Reply::Receipt {
                        run,
                        attempt,
                        ordinal,
                        outcome: b"committed".to_vec(),
                    }
                } else {
                    Reply::Miss {
                        run,
                        attempt,
                        ordinal,
                    }
                };
                W::write_reply(&mut output, &reply).unwrap();
                output.flush().unwrap();
            }
        }
    }
}

fn main() {
    let Ok(spec) = std::env::var("ORDITELA_DRIVER_FIXTURE") else {
        std::process::exit(64)
    };
    let (proto, rest) = spec.split_once(':').unwrap();
    let (mode, dir) = rest.split_once(':').unwrap();
    let dir = PathBuf::from(dir);
    match proto {
        "line" => serve::<Line>(mode, &dir),
        "binary" => serve::<Binary>(mode, &dir),
        _ => std::process::exit(64),
    }
}
