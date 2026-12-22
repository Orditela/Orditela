#![forbid(unsafe_code)]

mod demo;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod integrity_cli;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod work_cli;

use std::env;
use std::error::Error as StdError;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use orditela_local::{ArtifactStore, Effect, LocalHost, Outcome, Receipt, Role, Snapshot, inspect};

type CliResult<T> = Result<T, Box<dyn StdError>>;
const STORE: &str = "artifacts.sqlite3";
const HELP: &str = "\
orditela: local, trusted-operator host

  orditela integrity [--sha256 sha2|ring] COMMAND
  orditela integrity list                         list registered local capabilities
  orditela integrity hash FILE                    SHA-256 of one file
  orditela integrity manifest ROOT                print the source manifest
  orditela integrity check ROOT                   check resource availability with AOR
  orditela integrity write NEW_STATE ROOT [BASE]  publish SHA256SUMS; BASE is its prior SHA-256
  orditela integrity verify ROOT                  check SHA256SUMS against the entire tree
  orditela integrity lookup STATE                 inspect the original result, no resubmission

  orditela work DIR ACTION         JSON stdin/stdout (macOS/Linux); ack and start use a model
                                  init/status/assign/plan/context/ack/start/review/commit/lookup
                                  revise/retarget/reassign/stop/resume/assess/replan/apply/rollback

  orditela demo [NEW-DIR]          run the writer/reviewer and lost-reply scenario
  orditela init NEW-DIR            initialize a fresh private state directory
  orditela propose DIR KEY BASE    read a proposed document on stdin (first BASE is 0)
  orditela proposal DIR KEY        read the immutable proposal as its reviewer
  orditela comment DIR KEY         record the review from stdin
  orditela publish DIR KEY         submit the reviewed revision as its writer
  orditela artifact DIR KEY        read the revision actually published by this run
  orditela inspect DIR KEY         observe without changing ownership or lifecycle
  orditela revoke DIR KEY          revoke the writer's future submissions
  orditela cancel DIR KEY          record intent; this does not confirm termination
  orditela stop-if-unsent DIR KEY  confirm a requested stop only if nothing was dispatched
  orditela recover DIR KEY         look up the original receipt without dispatch
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("orditela: {error}");
            ExitCode::FAILURE
        }
    }
}

fn create_dir(dir: &Path) -> CliResult<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

fn owner(dir: &Path) -> CliResult<LocalHost> {
    if !dir.join("journal.sqlite3").is_file() {
        return Err("no journal; use init with a new directory".into());
    }
    Ok(LocalHost::open(dir)?)
}

fn store(dir: &Path) -> CliResult<ArtifactStore> {
    let path = dir.join(STORE);
    if !path.is_file() {
        return Err("artifact executor unavailable; no replacement was created".into());
    }
    Ok(ArtifactStore::open(&path)?)
}

fn input() -> CliResult<String> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

fn describe(effect: &Effect<Outcome>) -> String {
    match effect {
        Effect::Unsent => "unsent".into(),
        Effect::InDoubt(_) => "in_doubt".into(),
        Effect::Settled(r) => match r.outcome {
            Outcome::Published(n) => format!("published(revision={n})"),
            Outcome::Conflict(n) => format!("conflict(current_revision={n})"),
        },
    }
}

fn report(s: &Snapshot) {
    println!(
        "run={} state={:?} cancel_requested={} reviewed={} effect={}",
        s.run.run,
        s.state,
        s.cancel_requested,
        s.comment.is_some(),
        describe(&s.effect)
    );
}

fn operate(dir: &Path, key: &str, verb: &str) -> CliResult<()> {
    // Read stdin before claiming ownership; an idle operator must not hold the broker.
    let review = if verb == "comment" {
        Some(input()?)
    } else {
        None
    };
    let snapshot = inspect(dir, key)?;
    if verb == "inspect" {
        report(&snapshot);
        return Ok(());
    }
    if verb == "artifact" {
        if let Effect::Settled(Receipt {
            outcome: Outcome::Published(rev),
            ..
        }) = snapshot.effect
        {
            let body = store(dir)?
                .read_revision(&snapshot.run.domain, rev)?
                .ok_or("settled artifact bytes are missing")?;
            print!("{body}");
            return Ok(());
        }
        return Err("this run has no settled published revision".into());
    }
    let mut host = owner(dir)?;
    let run = snapshot.run;
    match verb {
        "proposal" => {
            let reader = host.bind(&run, Role::Reviewer)?;
            print!("{}", host.proposal(&reader)?);
            return Ok(());
        }
        "comment" => {
            let reader = host.bind(&run, Role::Reviewer)?;
            host.comment(&reader, review.as_deref().unwrap_or_default())?;
        }
        "publish" => {
            let before = host.snapshot(&run)?;
            if matches!(before.effect, Effect::Unsent) {
                let writer = host.bind(&run, Role::Writer)?;
                let permit = host.prepare(&writer)?;
                let _ = host.publish(&permit, &mut store(dir)?)?;
            }
            let snapshot = host.snapshot(&run)?;
            report(&snapshot);
            return match snapshot.effect {
                Effect::Settled(r) if matches!(r.outcome, Outcome::Published(_)) => Ok(()),
                Effect::Settled(_) => Err("revision conflict; inspect the new base".into()),
                _ => Err("outcome not confirmed; use recover, not a new submission".into()),
            };
        }
        "recover" => {
            if matches!(host.snapshot(&run)?.effect, Effect::InDoubt(_)) {
                // An unavailable executor is not evidence that nothing happened.
                if let Ok(mut executor) = store(dir) {
                    host.recover(&run, &mut executor)?;
                }
            }
            let after = host.snapshot(&run)?;
            report(&after);
            if matches!(after.effect, Effect::InDoubt(_)) {
                return Err("receipt unavailable; outcome remains in doubt".into());
            }
            return Ok(());
        }
        "cancel" => host.request_cancel(&run)?,
        "stop-if-unsent" => host.confirm_unstarted_stop(&run)?,
        "revoke" => host.revoke(&run)?,
        _ => return Err("unknown operation".into()),
    }
    report(&host.snapshot(&run)?);
    Ok(())
}

fn run() -> CliResult<()> {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|a| a.into_string().map_err(|_| "arguments must be UTF-8"))
        .collect::<Result<_, _>>()?;
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["help" | "--help" | "-h"] => print!("{HELP}"),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        ["integrity", args @ ..] => integrity_cli::command(args)?,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        ["work", dir, action] => work_cli::command(Path::new(dir), action)?,
        ["__demo_fixture", role @ ("writer" | "reviewer")] => demo::fixture(role)?,
        ["demo"] => {
            let temp = tempfile::tempdir()?;
            let dir = temp.path().join("state");
            create_dir(&dir)?;
            demo::run(&dir)?;
        }
        ["demo", dir] => {
            let dir = Path::new(dir);
            create_dir(dir)?;
            demo::run(dir)?;
        }
        ["init", dir] => {
            let dir = Path::new(dir);
            create_dir(dir)?;
            let _host = LocalHost::open(dir)?;
            ArtifactStore::open(&dir.join(STORE))?;
            println!("initialized; no run admitted");
        }
        ["propose", dir, key, base] => {
            let expected = base.parse::<i64>()?;
            let body = input()?;
            let mut host = owner(Path::new(dir))?;
            let run = host.admit(key, expected, &body)?;
            report(&host.snapshot(&run)?);
        }
        [
            verb @ ("proposal" | "comment" | "publish" | "artifact" | "inspect" | "revoke"
            | "cancel" | "stop-if-unsent" | "recover"),
            dir,
            key,
        ] => operate(Path::new(dir), key, verb)?,
        _ => return Err("invalid command; see orditela --help".into()),
    }
    Ok(())
}
