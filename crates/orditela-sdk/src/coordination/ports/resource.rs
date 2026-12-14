//! Resource and lease adapters for trusted non-Agent file work.
use super::*;
use crate::runtime::{Runtime, Store, inspect_existing};
use crate::work::artifact::{Proposal, files};
use std::fs::File;

/// A real exclusive lock held from the resource check through installation.
/// A check by itself never claims a command or publishes bytes.
pub struct CheckedFile {
    _lock: File,
    root: PathBuf,
    proposal: Proposal,
    identity: String,
}

pub fn binding(root: &Path, proposal: &Proposal) -> io::Result<String> {
    Ok(digest(&(
        root.canonicalize()?,
        digest(&proposal.path),
        &proposal.base_sha256,
        &proposal.sha256,
    )))
}

pub fn check_file(root: &Path, proposal: Proposal) -> io::Result<CheckedFile> {
    let root = root.canonicalize()?;
    let lock = File::open(&root)?;
    if !lock.metadata()?.is_dir()
        || !crate::work::valid_path(&proposal.path)
        || proposal.sha256 != crate::work::sha256(proposal.content.as_bytes())
    {
        return Err(error("invalid_file_request"));
    }
    let active = match lock.try_lock() {
        Ok(()) => Vec::new(),
        Err(std::fs::TryLockError::WouldBlock) => vec![digest(&proposal.path)],
        Err(_) => return Err(error("resource_lock_unavailable")),
    };
    let home = tempfile::tempdir()?;
    let resource = digest(&proposal.path);
    let identity = binding(&root, &proposal)?;
    let index = Index {
        conclusions: vec![proposal.sha256.clone()],
        verified: Vec::new(),
        files: Vec::new(),
        decisions: vec![identity.clone()],
        risks: Vec::new(),
    };
    check_dispatch(
        home.path(),
        &identity,
        &proposal.sha256,
        &index,
        &[resource],
        &active,
    )?;
    if !active.is_empty() {
        return Err(error("resource_busy"));
    }
    Ok(CheckedFile {
        _lock: lock,
        root,
        proposal,
        identity,
    })
}

impl CheckedFile {
    pub fn binding(&self) -> &str {
        &self.identity
    }

    /// Admit through the same workflow and durable checkpoints as coordinated
    /// work. No model session or acknowledgement is involved.
    pub fn claim<S: Store>(
        self,
        dir: &Path,
        store: &mut S,
        domain: &str,
        run: i64,
        mut checkpoint: impl FnMut(&mut S, &Value, &Value) -> io::Result<()>,
    ) -> io::Result<FilePermit> {
        let pin = inspect_existing(store, run, domain)?.ok_or_else(|| error("missing_file_pin"))?;
        if pin["state"] != "ready"
            || pin["kind"] != "write-artifact"
            || pin["binding"] != self.identity
            || pin["cancelled"] != false
        {
            return Err(error("invalid_file_pin"));
        }
        let intent = json!({"identity":digest(&("write-artifact",&pin["effect"])),
            "claimant":field(&pin,"plugin")?,"assignment":self.identity,
            "context":digest(&pin["domain"])});
        let lease = authorize_intent(
            dir,
            true,
            intent,
            &json!({"effect":pin["effect"]}),
            |prev, next| checkpoint(store, prev, next),
        )?;
        let authority = authority::Authority::for_file(dir, lease.clone(), &self.proposal);
        Ok(FilePermit {
            checked: self,
            authority,
            lease,
            effect: pin["effect"].clone(),
            run,
        })
    }
}

pub struct FilePermit {
    checked: CheckedFile,
    authority: authority::Authority,
    lease: Value,
    effect: Value,
    run: i64,
}

impl FilePermit {
    pub fn grant(&self) -> &Value {
        &self.lease
    }

    /// Only the SDK's original dispatch callback can consume this one-shot
    /// permission. A missing installation proof leaves its effect in doubt.
    pub fn execute<S: Store>(self, runtime: &mut Runtime<S>, metadata: Value) -> io::Result<Value> {
        let request = json!({"op":"execute","run":self.run,"binding":self.checked.identity});
        let mut permit = Some(self);
        runtime.request(request, |op| {
            let installed = permit.take()?.install(&op).ok()?;
            let receipt = json!({"effect":op["effect"],"artifact":installed,
                "metadata":metadata,"state":"settled"});
            Some(json!({"effect":op["effect"],"outcome":receipt.to_string()}))
        })
    }

    fn install(self, request: &Value) -> io::Result<Value> {
        let CheckedFile {
            _lock,
            root,
            mut proposal,
            identity,
        } = self.checked;
        if request["effect"] != self.effect
            || request["binding"] != identity
            || request["event"] != "dispatch"
        {
            return Err(error("file_dispatch_mismatch"));
        }
        self.authority.check().map_err(io::Error::other)?;
        let stage = files::stage(&root, &proposal).map_err(io::Error::other)?;
        proposal.stamp = Some(stage.stamp);
        proposal.staging = Some(stage.temporary().to_owned());
        stage
            .install(&proposal, Some(&self.authority))
            .map_err(io::Error::other)?;
        if !files::installed(&root, &proposal).map_err(io::Error::other)? {
            return Err(error("installation_unconfirmed"));
        }
        Ok(proposal.receipt())
    }
}

/// Read, never complete, the original Acativa receipt and verify both
/// its immutable command identity and its outcome digest.
pub fn check_receipt(dir: &Path, grant: &Value, result: &Value) -> io::Result<()> {
    let mut ac = open(dir, false)?;
    verify_store(&ac, grant)?;
    let key = json!({"runId":field(grant,"runId")?,"commandId":field(grant,"commandId")?,
        "attemptToken":field(grant,"attemptToken")?});
    let snapshot = ac.call("snapshot", json!({"runId":key["runId"]}))?;
    if command_identity(grant, field(grant, "runId")?, &snapshot)? != key
        || ac.call("lookup", json!({"idempotencyKey":field(grant,"identity")?}))? != key["runId"]
        || ac.call("receipt", key)?
            != json!({"identity":grant["identity"],"state":"completed","receiptSha256":digest(result)})
    {
        return Err(error("receipt_mismatch"));
    }
    Ok(())
}
