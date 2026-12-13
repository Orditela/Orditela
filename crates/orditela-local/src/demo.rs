use std::env;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use orditela_local::{
    ArtifactStore, Effect, EffectId, Error, Executor, Invocation, LocalHost, Outcome, Receipt,
    Role, RunState, Write, inspect,
};

use super::{CliResult, STORE, describe, input, report};

// These two trusted fixtures have only a text contract. Neither receives a
// journal path, a write permit, nor an API for submitting executor evidence.
pub(super) fn fixture(role: &str) -> CliResult<()> {
    let text = input()?;
    match role {
        "writer" => {
            let mut items = text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .peekable();
            if items.peek().is_none() {
                return Err("writer needs at least one checklist item".into());
            }
            println!("# Checklist\n");
            for item in items {
                println!("- {item}");
            }
        }
        "reviewer" => {
            let mut lines = text.lines();
            if lines.next() != Some("# Checklist") || lines.next() != Some("") {
                return Err("reviewer: missing checklist heading".into());
            }
            let mut count = 0;
            for line in lines {
                if line
                    .strip_prefix("- ")
                    .is_none_or(|item| item.trim().is_empty())
                {
                    return Err("reviewer: invalid checklist item".into());
                }
                count += 1;
            }
            if count == 0 {
                return Err("reviewer: empty checklist".into());
            }
            println!("Reviewed {count} checklist items.");
        }
        _ => return Err("unknown fixture".into()),
    }
    Ok(())
}

fn run_fixture(role: &str, text: &str) -> CliResult<String> {
    let mut child = Command::new(env::current_exe()?)
        .args(["__demo_fixture", role])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or("fixture stdin unavailable")?
        .write_all(text.as_bytes());
    let result = child.wait_with_output()?;
    sent?;
    if !result.status.success() {
        return Err("demo participant did not produce an outcome".into());
    }
    Ok(String::from_utf8(result.stdout)?)
}

/// The real executor commits, but this transport loses its reply and cannot
/// answer receipt queries until the demo reconnects to the executor directly.
struct LostReply<'a>(&'a mut ArtifactStore);

impl Executor<Write, Outcome> for LostReply<'_> {
    fn execute(&mut self, op: &Invocation<Write>) -> Option<Receipt<Outcome>> {
        let _ = self.0.execute(op);
        None
    }

    fn lookup(&mut self, _: &EffectId) -> Option<Receipt<Outcome>> {
        None
    }
}

pub(super) fn run(dir: &Path) -> CliResult<()> {
    let mut host = LocalHost::open(dir)?;
    let mut store = ArtifactStore::open(&dir.join(STORE))?;
    let draft = run_fixture(
        "writer",
        "Review the proposal\nPublish the reviewed revision\n",
    )?;
    let run = host.admit("document", 0, &draft)?;
    let reader = host.bind(&run, Role::Reviewer)?;
    let writer = host.bind(&run, Role::Writer)?;
    let proposed = host.proposal(&reader)?;
    let review = run_fixture("reviewer", &proposed)?;
    println!(
        "writer proposed:\n{proposed}reviewer: {}",
        review.trim_end()
    );
    host.comment(&reader, review.trim_end())?;
    match host.prepare(&reader) {
        Err(Error::Denied) => println!("reviewer write: denied"),
        _ => return Err("reviewer authorization did not reject the write".into()),
    }

    let queued = host.admit("revoked", 0, "Never publish this proposal.")?;
    let queued_reader = host.bind(&queued, Role::Reviewer)?;
    host.comment(&queued_reader, "Reviewed before revocation.")?;
    let queued_writer = host.bind(&queued, Role::Writer)?;
    let old_permit = host.prepare(&queued_writer)?;
    host.revoke(&queued)?;
    match host.publish(&old_permit, &mut store) {
        Err(Error::Denied | Error::Stale) => println!("queued writer after revocation: denied"),
        _ => return Err("revoked permit did not refuse dispatch".into()),
    }
    let before = inspect(dir, "document")?;
    if before != inspect(dir, "document")? || before.cancel_requested {
        return Err("dropping the observer changed the run".into());
    }
    let permit = host.prepare(&writer)?;
    let uncertain = host.publish(&permit, &mut LostReply(&mut store))?;
    let writes = store.write_count(&run.domain)?;
    println!(
        "lost reply: {} external_writes={writes}",
        describe(&uncertain)
    );
    if !matches!(uncertain, Effect::InDoubt(_)) || writes != 1 {
        return Err("failure injection did not leave one unacknowledged write".into());
    }
    host.request_cancel(&run)?;
    report(&host.snapshot(&run)?);
    drop(host);
    drop(store);

    let mut owner = LocalHost::open(dir)?;
    let mut executor = ArtifactStore::open(&dir.join(STORE))?;
    let offline = owner.recover(&run, &mut LostReply(&mut executor))?;
    println!("reopened, receipt unavailable: {}", describe(&offline));
    if offline != uncertain {
        return Err("original uncertain identity changed on restart".into());
    }
    let result = owner.recover(&run, &mut executor)?;
    let again = owner.recover(&run, &mut executor)?;
    let final_state = owner.snapshot(&run)?;
    let writes = executor.write_count(&run.domain)?;
    let bytes = executor.read_revision(&run.domain, 1)?;
    report(&final_state);
    if !matches!(&result, Effect::Settled(r) if r.outcome == Outcome::Published(1))
        || again != result
        || final_state.state != RunState::Completed
        || !final_state.cancel_requested
        || writes != 1
        || bytes.as_deref() != Some(draft.as_str())
    {
        return Err(
            "recovery did not settle the original document exactly once in this fixture".into(),
        );
    }
    println!("after repeated recovery: external_writes={writes}");
    Ok(())
}
