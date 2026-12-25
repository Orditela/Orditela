//! One invocation per new private state directory. The SDK journal owns
//! every effect; the only additional cell is the private coordination handoff.
use super::*;
use crate::LocalHost;
use orditela_sdk::{
    coordination::{self, resource::FilePermit},
    runtime::{Runtime, Store, inspect_existing},
    work::digest,
};
use serde_json::json;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

const DOMAIN: &str = "source-integrity";
const HANDOFF: &str = "integrity.claim";
const RUN: i64 = 1;
const KIND: &str = "write-artifact";

fn error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

struct Job {
    state: PathBuf,
    root: PathBuf,
    host: LocalHost,
    pin: Value,
    expected: String,
    count: usize,
    provider: &'static str,
}

fn session(host: &mut LocalHost) -> io::Result<Runtime<&mut LocalHost>> {
    let mut runtime = Runtime::new(host);
    runtime.request(
        json!({"op":"open","domain":DOMAIN,"channels":[KIND],"allowed":[KIND],
        "ceiling":orditela_sdk::kind_from_tag(KIND).unwrap().bit()}),
        |_| None,
    )?;
    Ok(runtime)
}

fn checkpoint(host: &mut LocalHost, previous: &Value, next: &Value) -> io::Result<()> {
    let (revision, bytes) = host.load(HANDOFF)?;
    if revision > 0 && serde_json::from_slice::<Value>(&bytes)? != *previous {
        return Err(error("claim_identity_changed"));
    }
    if !host.compare_exchange(HANDOFF, revision, &serde_json::to_vec(next)?)? {
        return Err(error("claim_checkpoint_conflict"));
    }
    Ok(())
}

impl Job {
    fn begin(dir: PathBuf, draft: &Draft, provider: &'static str) -> io::Result<Self> {
        let state = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?
            .join(dir.file_name().ok_or_else(|| error("invalid_state"))?);
        if state.starts_with(&draft.root) {
            return Err(error("state_inside_source"));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    error("new_state_required_use_lookup")
                } else {
                    error("state_unavailable")
                }
            })?;
        let mut host = LocalHost::open(&state).map_err(|_| error("state_unavailable"))?;
        let plugin = digest(&(sha256(&fs::read(env::current_exe()?)?), provider));
        let binding = resource::binding(&draft.root, &draft.proposal)?;
        let pin = {
            let mut runtime = session(&mut host)?;
            runtime.request(json!({"op":"load","plugin":plugin}), |_| None)?;
            runtime.request(
                json!({"op":"activate","plugin":plugin,"expected":0}),
                |_| None,
            )?;
            runtime.request(json!({"op":"begin","kind":KIND,"run":RUN,"context":TARGET,
                "channels":[KIND],"binding":binding,"payload":json!({"provider":provider,
                "expected":draft.proposal.receipt(),"base":draft.proposal.base_sha256}).to_string()}),|_|None)?
        };
        Ok(Self {
            state,
            root: draft.root.clone(),
            host,
            pin,
            expected: draft.proposal.sha256.clone(),
            count: draft.count,
            provider,
        })
    }

    fn cancel(&mut self) -> io::Result<()> {
        let pin = session(&mut self.host)?.request(json!({"op":"cancel","run":RUN}), |_| None)?;
        if pin["effect"] != self.pin["effect"] || pin["state"] != "stopped" {
            return Err(error("stop_unconfirmed"));
        }
        Ok(())
    }

    fn claim(mut self, checked: CheckedFile) -> io::Result<(Self, FilePermit)> {
        let mut last = Value::Null;
        let result = checked.claim(
            &self.state,
            &mut self.host,
            DOMAIN,
            RUN,
            |host, previous, next| {
                checkpoint(host, previous, next)?;
                last = next.clone();
                Ok(())
            },
        );
        let permit = match result {
            Ok(permit) => permit,
            Err(e) => {
                self.cancel()?;
                if !last.is_null() && !coordination::reconcile_unsent(&self.state, &last)? {
                    return Err(error("claim_unconfirmed"));
                }
                return Err(e);
            }
        };
        if let Err(e) = checkpoint(&mut self.host, &last, permit.grant()) {
            self.cancel()?;
            coordination::settle(&self.state, permit.grant(), "stopped", &Value::Null)?;
            return Err(e);
        }
        Ok((self, permit))
    }

    fn commit(
        mut self,
        permit: FilePermit,
        render: &Capability<PathBuf, Manifest>,
    ) -> io::Result<Product> {
        let grant = permit.grant().clone();
        let checked = render.call(self.root.clone()).and_then(|manifest| {
            if self.expected != sha256(manifest.contents.as_bytes()) {
                return Err(error("source_changed"));
            }
            Ok(())
        });
        if let Err(reason) = checked {
            self.cancel()?;
            coordination::settle(&self.state, &grant, "stopped", &Value::Null)?;
            return Err(reason);
        }
        let mut runtime = session(&mut self.host)?;
        runtime.request(json!({"op":"load","plugin":self.pin["plugin"]}), |_| None)?;
        let terminal = permit.execute(
            &mut runtime,
            json!({"files":self.count,"provider":self.provider}),
        )?;
        if terminal["state"] != "settled" || terminal["effect"] != self.pin["effect"] {
            return Err(error("outcome_unconfirmed_use_lookup"));
        }
        let receipt = outcome(&terminal)?;
        coordination::settle(&self.state, &grant, "completed", &receipt)
            .map_err(|_| error("written_settlement_unconfirmed"))?;
        Ok(Product {
            root: self.root,
            receipt,
        })
    }
}

fn outcome(pin: &Value) -> io::Result<Value> {
    let receipt: Value = serde_json::from_str(
        pin["outcome"]
            .as_str()
            .ok_or_else(|| error("missing_outcome"))?,
    )?;
    if receipt["effect"] != pin["effect"] || receipt["artifact"]["path"] != TARGET {
        return Err(error("receipt_mismatch"));
    }
    Ok(receipt)
}

pub(super) fn lookup(state: PathBuf) -> io::Result<Value> {
    let meta = state.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || !state.join("journal.sqlite3").is_file() {
        return Err(error("invalid_state"));
    }
    let host = LocalHost::open(&state).map_err(|_| error("state_unavailable"))?;
    let pin = inspect_existing(&host, RUN, DOMAIN)?.ok_or_else(|| error("missing_effect"))?;
    if pin["state"] != "settled" {
        return Err(error(if pin["state"] == "stopped" {
            "stopped_before_dispatch"
        } else {
            "outcome_unconfirmed"
        }));
    }
    let receipt = outcome(&pin)?;
    let (_, bytes) = host.load(HANDOFF)?;
    let grant: Value = serde_json::from_slice(&bytes)?;
    if grant["assignment"] != pin["binding"]
        || grant["claimant"] != pin["plugin"]
        || grant["identity"] != digest(&(KIND, &pin["effect"]))
    {
        return Err(error("claim_identity_changed"));
    }
    resource::check_receipt(&state, &grant, &receipt)?;
    Ok(receipt)
}

pub(super) fn compose(
    draft: Capability<Source, Draft>,
    gate: Capability<Draft, CheckedFile>,
    render: Capability<PathBuf, Manifest>,
    provider: &'static str,
) -> Capability<Write, Product> {
    let checked = Capability::new(move |request: Write| {
        if request.state.try_exists()? {
            return Err(error("new_state_required_use_lookup"));
        }
        let draft = draft.call(request.source)?;
        let mut job = Job::begin(request.state, &draft, provider)?;
        let base = draft.proposal.base_sha256.clone();
        let checked = gate.call(draft).and_then(|guard| {
            files::verify_source(&job.root, TARGET, base.as_deref()).map_err(io::Error::other)?;
            Ok(guard)
        });
        match checked {
            Ok(guard) => Ok((job, guard)),
            Err(e) => {
                job.cancel()?;
                Err(e)
            }
        }
    });
    checked
        .then(Capability::new(|(job, guard): (Job, CheckedFile)| {
            job.claim(guard)
        }))
        .then(Capability::new(move |(job, permit): (Job, FilePermit)| {
            job.commit(permit, &render)
        }))
}
