use super::*;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

fn socket_path(dir: &Path, run: u64) -> PathBuf {
    dir.join(format!("turn-{run}"))
}

fn contact(dir: &Path, run: u64) -> io::Result<UnixDatagram> {
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.connect(socket_path(dir, run))?;
    Ok(socket)
}

/// An interrupted approval may exist only in the runtime. Conversely a
/// stopped projection may have been saved before its checkpoint was closed.
fn withdraw_approval(owner: &mut Owner, index: usize) -> Result<()> {
    let action = &owner.work.actions[index];
    if !matches!(
        action.state,
        State::Proposed | State::Stopped | State::StopRequested
    ) || action.execution_grant.is_some()
        || action.proposal.as_ref().is_none_or(|p| p.stamp.is_some())
    {
        return Ok(());
    }
    let payload = owner.publication(index)?;
    let pin = if action.state == State::Proposed {
        let current = effects::publication_pin(owner, index, &payload)?;
        if current
            .as_ref()
            .is_none_or(|p| matches!(p["state"].as_str(), Some("ready" | "yielded")))
        {
            return Ok(());
        }
        current
    } else {
        effects::withdraw_pin(owner, index, &payload)?
    };
    let a = &mut owner.work.actions[index];
    let run = effects::publication(index);
    if let Some(terminal) = pin.as_ref().filter(|p| p["state"] == "settled") {
        let receipt = effects::receipt(terminal)?;
        if a.state == State::Stopped && receipt.get("notPublished").is_some() {
            return Ok(());
        }
        a.run = Some(run);
        // The verified original ledger, not a stale stop projection, decides.
        if a.state == State::Stopped {
            a.state = State::Unknown;
        }
        return owner.mark_installed(index, receipt);
    }
    if pin.as_ref().is_some_and(|p| p["state"] == "in_doubt") {
        a.run = Some(run);
        a.state = State::Unknown;
        owner.work.event(
            "publication_lookup_required",
            json!({"id":payload["id"],"run":run}),
        )?;
    } else if a.state != State::Stopped {
        if pin.is_some() {
            a.run = Some(run)
        }
        owner
            .work
            .close(index, State::Stopped, "proposal_withdrawn")?;
    } else {
        return Ok(());
    }
    owner.save()
}

pub(super) fn cancel(dir: &Path, owner: &mut Owner) -> Result<()> {
    let mut result = Ok(());
    for i in 0..owner.work.actions.len() {
        if let Err(error) = cancel_one(dir, owner, i)
            && result.is_ok()
        {
            result = Err(error)
        }
    }
    result
}

fn cancel_one(dir: &Path, owner: &mut Owner, i: usize) -> Result<()> {
    withdraw_approval(owner, i)?;
    let a = &owner.work.actions[i];
    if a.state != State::StopRequested {
        return Ok(());
    }
    let run = a.run.ok_or("missing_run")?;
    if run == effects::publication(i) {
        let payload = owner.publication(i)?;
        effects::withdraw_pin(owner, i, &payload)?;
        return Ok(());
    }
    let id = a.task.id.clone();
    let binding = artifact::sha256(
        a.binding
            .as_ref()
            .ok_or("missing_binding")?
            .to_string()
            .as_bytes(),
    );
    let pin = effects::inspect(owner, run)?;
    check(
        pin["kind"] == "call-model" && pin["context"] == id && pin["binding"] == binding,
        "turn_pin_mismatch",
    )?;
    if pin["state"] == "settled" {
        return Ok(());
    }
    let task = effects::cancel(owner, run)?;
    if task["state"] == "in_doubt"
        && let Ok(socket) = contact(dir, run)
    {
        let _ = socket.send(&[1]);
    }
    Ok(())
}

#[derive(Default)]
struct Monitor {
    cause: Option<&'static str>,
    until: Option<u64>,
    renewal: Option<tokio::sync::oneshot::Receiver<io::Result<u64>>>,
}

fn remaining(until: u64) -> Option<Duration> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Duration::from_millis(until)
        .checked_sub(now)
        .filter(|d| !d.is_zero())
}

pub(super) fn check_lease(grant: Option<&Value>) -> Result<()> {
    if let Some(g) = grant {
        check(
            g["leaseUntilUnixMs"].as_u64().and_then(remaining).is_some(),
            "lease_expired",
        )?;
    }
    Ok(())
}

impl Monitor {
    async fn watch(
        &mut self,
        dir: &Path,
        socket: &tokio::net::UnixDatagram,
        grant: Option<&Value>,
    ) {
        let mut buf = [0; 1];
        self.cause = Some(tokio::select! {
            biased;
            signal=socket.recv(&mut buf)=>if matches!(signal,Ok(1)){"control_stop"}else{"control_unconfirmed"},
            reason=self.maintain(dir,grant)=>reason,
        });
    }

    async fn maintain(&mut self, dir: &Path, grant: Option<&Value>) -> &'static str {
        let Some(grant) = grant else {
            return std::future::pending().await;
        };
        let Some(interval) = grant["renewAfterMs"].as_u64().filter(|v| *v > 0) else {
            return "invalid_lease";
        };
        loop {
            let Some(left) = self.until.and_then(remaining) else {
                return "lease_expired";
            };
            tokio::time::sleep(left.saturating_sub(Duration::from_millis(interval))).await;
            let Some(left) = self.until.and_then(remaining) else {
                return "lease_expired";
            };
            let (send, recv) = tokio::sync::oneshot::channel();
            let path = dir.to_owned();
            let original = grant.clone();
            // Only this worker owns a renewal. The control loop must remain
            // pollable even while the private pipe waits for a reply or exit.
            if std::thread::Builder::new()
                .spawn(move || {
                    let _ = send.send(coordination::renew(&path, &original));
                })
                .is_err()
            {
                return "renewal_failed";
            }
            self.renewal = Some(recv);
            let renewed = tokio::select! {
                biased;
                _=tokio::time::sleep(left)=>return "lease_expired",
                result=self.renewal.as_mut().unwrap()=>result,
            };
            self.renewal = None;
            match renewed {
                Ok(Ok(until)) => self.until = Some(until),
                _ => return "renewal_failed",
            }
        }
    }

    fn finish(&mut self, cleanup: bool, observed: Option<u128>) -> Value {
        if let Some(mut pending) = self.renewal.take() {
            match pending.try_recv() {
                Ok(Ok(until)) => self.until = Some(until),
                _ => {
                    self.cause.get_or_insert("renewal_unconfirmed");
                }
            }
        }
        if self
            .until
            .is_some_and(|t| observed.is_none_or(|at| at >= u128::from(t)))
        {
            self.cause.get_or_insert("lease_expired");
        }
        json!({"cleanupPending":cleanup,"stopCause":self.cause,"leaseUntilUnixMs":self.until,
            "observedAtUnixMs":observed.and_then(|ms|u64::try_from(ms).ok())})
    }
}

fn apply_control(owner: &mut Owner, index: usize, control: &Value) {
    let action = &mut owner.work.actions[index];
    action.cleanup_pending = control["cleanupPending"] == true;
    action.stop_cause = control["stopCause"].as_str().map(str::to_owned);
    if action.stop_cause.is_none()
        && (action.epoch != owner.work.epoch || action.state == State::StopRequested)
    {
        action.stop_cause = Some("control_stop".into());
    }
    if let Some(grant) = &mut action.grant {
        if let Some(until) = control["leaseUntilUnixMs"].as_u64() {
            grant["leaseUntilUnixMs"] = json!(until);
        }
        if action.stop_cause.is_none()
            && control["observedAtUnixMs"].is_null()
            && check_lease(Some(grant)).is_err()
        {
            action.stop_cause = Some("lease_expired".into());
        }
    }
}

fn received(owner: &mut Owner, index: usize, pin: &Value, outcome: Option<Value>) -> Result<()> {
    let action = &owner.work.actions[index];
    let run = action.run.ok_or("missing_run")?;
    let binding = action.binding.as_ref().ok_or("missing_binding")?;
    check(
        pin["run"] == run
            && run == effects::turn(index, action.ack.is_none())
            && pin["context"] == action.task.id
            && pin["kind"] == "call-model"
            && pin["binding"] == artifact::sha256(binding.to_string().as_bytes()),
        "turn_pin_mismatch",
    )?;
    let mut receipt = effects::recover(owner, run, outcome)?;
    if let Some(control) = receipt
        .as_object_mut()
        .and_then(|v| v.remove("_supervision"))
    {
        apply_control(owner, index, &control);
    }
    if receipt["failed"] == true {
        if receipt["stopped"] == true || receipt["cancellationObserved"] == true {
            if owner.work.actions[index].cleanup_pending {
                return owner.work.close(
                    index,
                    State::StopRequested,
                    "cancellation_cleanup_pending",
                );
            }
            return owner.work.close(index, State::Stopped, "turn_closed");
        }
        return owner.work.close(index, State::Failed, "turn_failed");
    }
    if owner.work.finish(index, receipt).is_err() {
        owner
            .work
            .close(index, State::Failed, "invalid_turn_receipt")?;
    }
    Ok(())
}

fn record_admission(
    dir: &Path,
    input: &Value,
    index: usize,
    run: u64,
    intent: &Value,
    next: &Value,
) -> Result<()> {
    let mut owner = Owner::open(dir)?;
    check(owner.target(input)? == index, "stale_action")?;
    owner.work.ready()?;
    let a = &owner.work.actions[index];
    let claiming = next.get("command").is_some();
    check(
        a.state == State::Running
            && a.run == Some(run)
            && a.intent.as_ref() == Some(intent)
            && a.before_admission != claiming
            && a.grant.is_none(),
        "stale_claim",
    )?;
    let task = effects::inspect(&mut owner, run)?;
    check(
        task["state"]
            == (if run == effects::publication(index) {
                "yielded"
            } else {
                "ready"
            })
            && task["cancelled"] == false,
        "claim_not_ready",
    )?;
    owner.work.actions[index].before_admission = false;
    owner.work.actions[index].intent = Some(next.clone());
    owner.work.event(
        if claiming {
            "claim_requested"
        } else {
            "admission_requested"
        },
        json!({"id":input["id"],"run":run}),
    )?;
    owner.save()
}

pub(super) fn close_unsent(
    dir: &Path,
    owner: &mut Owner,
    index: usize,
    run: u64,
    reason: &str,
) -> Result<()> {
    let pin = if run == effects::publication(index) {
        effects::publication_pin(owner, index, &owner.publication(index)?)?
            .ok_or("missing_approval_pin")?
    } else {
        effects::inspect(owner, run)?
    };
    check(
        pin["context"] == owner.work.actions[index].task.id
            && matches!(pin["state"].as_str(), Some("ready" | "yielded" | "stopped")),
        "unsent_unconfirmed",
    )?;
    let task = if pin["state"] == "stopped" {
        pin
    } else {
        effects::cancel(owner, run)?
    };
    check(
        task["state"] == "stopped"
            && task["cancelled"] == true
            && task["context"] == owner.work.actions[index].task.id,
        "cancellation_unconfirmed",
    )?;
    owner.work.close(index, State::Stopped, reason)?;
    owner.save()?;
    reconcile_stopped(dir, owner, index)?;
    owner.settle(dir)
}

fn reconcile_stopped(dir: &Path, owner: &mut Owner, index: usize) -> Result<()> {
    let action = &owner.work.actions[index];
    if !matches!(action.reconciliation(), Some("admission" | "claim")) {
        return Ok(());
    }
    let run = action.run.ok_or("missing_run")?;
    let id = action.task.id.clone();
    check(
        run == (if action.execution_grant.is_some() {
            effects::publication(index)
        } else {
            effects::turn(index, false)
        }) && action.state == State::Stopped,
        "unsent_unconfirmed",
    )?;
    let pin = effects::inspect(owner, run)?;
    check(
        pin["state"] == "stopped" && pin["context"] == id,
        "unsent_unconfirmed",
    )?;
    owner.settle_one(dir, index)
}

pub(super) fn lookup(dir: &Path, owner: &mut Owner, index: usize) -> Result<()> {
    withdraw_approval(owner, index)?;
    let action = &owner.work.actions[index];
    if action.cleanup_pending {
        if let Some(run) = action.run
            && let Ok(socket) = contact(dir, run)
        {
            let _ = socket.send(&[2]);
        }
        return Ok(());
    }
    if action.state == State::Stopped {
        return reconcile_stopped(dir, owner, index);
    }
    if !matches!(
        action.state,
        State::Running
            | State::Acknowledging
            | State::StopRequested
            | State::Publishing
            | State::Unknown
    ) {
        return Ok(());
    }
    let run = action.run.ok_or("missing_run")?;
    if run != effects::publication(index) || action.execution_grant.is_some() {
        match contact(dir, run) {
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(_) => return Err("control_channel_unconfirmed".into()),
        }
    }
    let task = if run == effects::publication(index) {
        effects::publication_pin(owner, index, &owner.publication(index)?)?
            .ok_or("missing_approval_pin")?
    } else {
        effects::inspect(owner, run)?
    };
    if matches!(
        task["state"].as_str(),
        Some("ready" | "yielded" | "stopped")
    ) {
        return close_unsent(dir, owner, index, run, "unsent");
    } else if run == effects::publication(index) {
        let p = owner.work.actions[index]
            .proposal
            .as_ref()
            .ok_or("missing_proposal")?;
        let proof = if task["state"] == "settled" || p.stamp.is_none() {
            None
        } else {
            files::installed(&owner.root, p)?.then(|| p.receipt())
        };
        let receipt = effects::recover(owner, run, proof)?;
        owner.mark_installed(index, receipt)?;
        return Ok(());
    } else if task["state"] == "settled" {
        received(owner, index, &task, None)?;
    } else if owner.work.actions[index].state != State::Unknown {
        owner
            .work
            .close(index, State::Unknown, "turn_unconfirmed")?;
    } else {
        return Ok(());
    }
    owner.save()
}

pub(super) fn claim(
    dir: &Path,
    owner: &mut Owner,
    input: &Value,
    index: usize,
    view: &Value,
    publication: Option<(&Value, &coordination::Authority)>,
) -> Result<()> {
    let run = owner.work.actions[index].run.ok_or("missing_run")?;
    drop(owner.host.take().ok_or("writer_unavailable")?);
    let result = coordination::authorize(
        view,
        &view["actions"][index],
        dir,
        publication.map(|(p, _)| p),
        |intent, next| {
            if let Some((_, original)) = publication {
                original.check().map_err(io::Error::other)?;
                if next["database"]
                    != owner.work.actions[index]
                        .execution_grant
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing_turn_grant"))?["database"]
                {
                    return Err(io::Error::other("claim_database_mismatch"));
                }
            }
            record_admission(dir, input, index, run, intent, next).map_err(io::Error::other)?;
            if let Some((_, original)) = publication {
                original.check().map_err(io::Error::other)?;
            }
            Ok(())
        },
    );
    *owner = Owner::open(dir)?;
    let grant = match result {
        Ok(g) => g,
        Err(e) => {
            let reason = match (owner.work.actions[index].before_admission, e.kind()) {
                (true, io::ErrorKind::PermissionDenied) => "dispatch_refused",
                (true, _) => "authorization_not_sent",
                _ => "authorization_failed",
            };
            close_unsent(dir, owner, index, run, reason)?;
            return Err(reason.into());
        }
    };
    let a = &mut owner.work.actions[index];
    check(
        a.run == Some(run)
            && a.task.id == view["actions"][index]["id"]
            && a.intent.as_ref().is_some_and(|i| {
                i["identity"] == grant["identity"]
                    && i["database"] == grant["database"]
                    && ["runId", "commandId", "attemptToken"]
                        .iter()
                        .all(|k| i["command"][*k] == grant[*k])
            }),
        "grant_identity",
    )?;
    a.grant = Some(grant);
    owner.save()?;
    if owner.target(input).is_err()
        || owner.work.ready().is_err()
        || owner.work.actions[index].state != State::Running
    {
        close_unsent(dir, owner, index, run, "unsent")?;
        return Err("revoked".into());
    }
    Ok(())
}

pub(super) fn file_claim(
    dir: &Path,
    owner: &mut Owner,
    input: &Value,
    index: usize,
    payload: &Value,
    access: &mut coordination::Authority,
) -> Result<()> {
    let run = effects::publication(index);
    let view = owner.work.view()?;
    let intent = coordination::file_intent(&view, &view["actions"][index], payload)
        .map_err(|_| "invalid_file_intent")?;
    let path = socket_path(dir, run);
    let socket = UnixDatagram::bind(&path).map_err(|_| "control_channel_unavailable")?;
    let a = &mut owner.work.actions[index];
    a.execution_grant = a.grant.take();
    a.intent = Some(intent.clone());
    a.before_admission = true;
    owner
        .work
        .close(index, State::Running, "publication_requested")?;
    owner.save()?;
    let result = claim(dir, owner, input, index, &view, Some((payload, access)));
    drop(socket);
    let _ = std::fs::remove_file(path);
    result?;
    let a = &owner.work.actions[index];
    if a.grant.as_ref().is_none_or(|g| {
        ["identity", "assignment", "claimant", "context"]
            .iter()
            .any(|k| g[*k] != intent[*k])
    }) {
        return Err("publication_identity".into());
    }
    if let Err(e) = access.bind_file(
        a.intent.as_ref().ok_or("missing_intent")?,
        a.grant.as_ref().ok_or("missing_file_grant")?,
    ) {
        close_unsent(dir, owner, index, run, "publication_denied")?;
        return Err(e);
    }
    Ok(())
}

pub(super) fn dispatch(dir: &Path, input: &Value, ack: bool) -> Result<Value> {
    check(
        input["allowHostEnvironment"] == true,
        "host_environment_not_authorized",
    )?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "executor_unavailable")?;
    let mut owner = Owner::open(dir)?;
    let index = owner.target(input)?;
    owner.work.eligible(index, ack)?;
    let mut work = owner.work.view()?;
    work["allowHostEnvironment"] = json!(true);
    let action = &work["actions"][index];
    coordination::current(&owner.work, index, dir, false)?;
    let id = field(input, "id")?;
    let launch = agent::prepare(&work, id, &owner.root)?;
    let run = effects::turn(index, ack);
    let path = socket_path(dir, run);
    let intent = if !ack && owner.work.actions[index].coordinated {
        Some(coordination::claim_intent(&work, action).map_err(|_| "invalid_claim")?)
    } else {
        None
    };
    let binding = launch.binding.clone();
    effects::begin(&mut owner, index, run, &binding)?;
    owner
        .work
        .begin(index, ack, binding.clone(), intent.clone(), run)?;
    owner.save()?;
    let socket = match UnixDatagram::bind(&path).and_then(|socket| {
        socket.set_nonblocking(true)?;
        Ok(socket)
    }) {
        Ok(socket) => socket,
        Err(_) => {
            close_unsent(dir, &mut owner, index, run, "control_channel_unavailable")?;
            return Err("control_channel_unavailable".into());
        }
    };
    let grant = if intent.is_some() {
        if let Err(reason) = claim(dir, &mut owner, input, index, &work, None) {
            let _ = std::fs::remove_file(path);
            return Err(reason);
        }
        if let Err(reason) = coordination::current(&owner.work, index, dir, false) {
            let _ = std::fs::remove_file(path);
            close_unsent(dir, &mut owner, index, run, "unsent")?;
            return Err(reason);
        }
        owner.work.actions[index].grant.clone()
    } else {
        None
    };
    let mut launch = Some(launch);
    let mut admitted = None;
    let dispatched = effects::execute(&mut owner, run, false, &binding, || {
        admitted = launch.take();
        None
    })?;
    let launch = admitted.ok_or("not_dispatched")?;
    drop(owner);
    let socket = {
        let _entered = rt.enter();
        tokio::net::UnixDatagram::from_std(socket).map_err(|_| "control_channel_unavailable")?
    };
    let mut monitor = Monitor {
        until: grant.as_ref().and_then(|g| g["leaseUntilUnixMs"].as_u64()),
        ..Default::default()
    };
    let mut observed = None;
    let report: io::Result<agent::TurnReport> = rt.block_on(async {
        let mut owner = Owner::open(dir).map_err(io::Error::other)?;
        let task = effects::inspect(&mut owner, run).map_err(io::Error::other)?;
        let access = coordination::current(&owner.work, index, dir, false);
        if task["effect"] != dispatched["effect"]
            || task["cancelled"] != false
            || task["state"] != "in_doubt"
            || owner.target(input).is_err()
            || access.is_err()
        {
            return Ok(agent::TurnReport {
                outcome: Ok(Err("revoked_before_launch".into())),
                cleanup: None,
            });
        }
        drop(owner);
        Ok(launch
            .run(
                &access.map_err(io::Error::other)?,
                monitor.watch(dir, &socket, grant.as_ref()),
                |event| {
                    if event["kind"] == "terminal_observed" {
                        observed = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .map(|age| age.as_millis());
                    }
                },
            )
            .await)
    });
    let agent::TurnReport { outcome, cleanup } =
        report.map_err(|_| "turn_preflight_unconfirmed")?;
    let mut owner = Owner::open(dir)?;
    let pin = effects::inspect(&mut owner, run)?;
    check(pin["effect"] == dispatched["effect"], "turn_pin_mismatch")?;
    check(
        owner.work.actions[index].grant == grant,
        "turn_grant_mismatch",
    )?;
    let control = monitor.finish(cleanup.is_some(), observed);
    let error = match outcome {
        Err(_) => {
            apply_control(&mut owner, index, &control);
            owner
                .work
                .close(index, State::Unknown, "turn_unconfirmed")?;
            Some("turn_unconfirmed")
        }
        Ok(result) => {
            let mut result = result.unwrap_or_else(|reason| {
                let cancelled =
                    matches!(reason.as_str(), "agent_stopped" | "revoked_before_launch");
                json!({"failed":true,"cancellationObserved":cancelled,
                "stopped":cancelled && cleanup.is_none()})
            });
            result["_supervision"] = control;
            received(&mut owner, index, &pin, Some(result))?;
            (owner.work.actions[index].state == State::Failed).then_some("turn_failed")
        }
    };
    owner.save()?;
    if let Some(cleanup) = cleanup {
        drop(owner);
        // A later lookup can request another close of this very session.
        // Socket disappearance never certifies that its child was reaped.
        rt.block_on(async {
            let mut message = [0; 1];
            while !cleanup.confirm().await {
                eprintln!("orditela: cleanup_pending; use lookup for the original action");
                loop {
                    let count = socket
                        .recv(&mut message)
                        .await
                        .map_err(|_| "cleanup_unconfirmed")?;
                    if count == 1 && message[0] == 2 {
                        break;
                    }
                }
            }
            Ok::<(), String>(())
        })?;
        owner = Owner::open(dir)?;
        let pin = effects::inspect(&mut owner, run)?;
        check(
            pin["effect"] == dispatched["effect"]
                && owner.work.actions[index].run == Some(run)
                && owner.work.actions[index].cleanup_pending,
            "cleanup_identity",
        )?;
        owner.work.actions[index].cleanup_pending = false;
        if owner.work.actions[index].state == State::StopRequested
            && pin["state"] == "settled"
            && effects::receipt(&pin)?["cancellationObserved"] == true
        {
            owner.work.close(index, State::Stopped, "turn_closed")?;
        }
        owner
            .work
            .event("cleanup_confirmed", json!({"id":id,"run":run}))?;
        owner.save()?;
    }
    let _ = std::fs::remove_file(path);
    owner.settle(dir)?;
    if let Some(error) = error {
        return Err(error.into());
    }
    owner.work.view()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_file_receipt_survives_cancellation_and_writer_contention() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("repo");
        std::fs::create_dir(&workspace).unwrap();
        let dir = root.path().join("work");
        let mut owner = Owner::init(
            &dir,
            &json!({"workId":"document","goal":"Publish title",
            "workspace":workspace,"requirements":[],"scope":["title.txt"]}),
        )
        .unwrap();
        let task = assignment(
            &json!({"id":"title","stepId":"title","step":"Publish title",
            "agent":"codex","model":"default","scope":["title.txt"]}),
        )
        .unwrap();
        let mut proposal = artifact::Proposal::parse(
            json!({"path":"title.txt","baseSha256":null,
            "content":"Title\n"}),
            &task.scope,
        )
        .unwrap();
        owner.work.assign(task, false).unwrap();
        owner.save().unwrap();
        let run = effects::publication(0);
        let payload = json!({"id":"title","path":proposal.path,"sha256":proposal.sha256});
        effects::begin(&mut owner, 0, run, &payload).unwrap();
        let mut installed = None;
        let pending = effects::execute(&mut owner, run, true, &payload, || {
            let stage = files::stage(&workspace, &proposal).unwrap();
            proposal.stamp = Some(stage.stamp);
            stage.install(&proposal, None).unwrap();
            assert!(files::installed(&workspace, &proposal).unwrap());
            installed = Some(proposal.receipt());
            None
        })
        .unwrap();
        assert_eq!(pending["state"], "in_doubt");
        let receipt = installed.unwrap();
        assert_eq!(
            receipt["sha256"],
            artifact::sha256(&std::fs::read(workspace.join("title.txt")).unwrap())
        );
        let cancelled = effects::cancel(&mut owner, run).unwrap();
        assert_eq!(cancelled["state"], "in_doubt");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let result = receipt.clone();
            let dir = &dir;
            threads.spawn(move || {
                let mut writer = Owner::open(dir).unwrap();
                tx.send(effects::recover(&mut writer, run, Some(result)))
                    .unwrap();
            });
            let blocked = rx.recv_timeout(Duration::from_millis(1600));
            drop(owner);
            assert!(matches!(
                blocked,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap(),
                receipt
            );
        });
        let mut reopened = Owner::open(&dir).unwrap();
        let settled = effects::inspect(&mut reopened, run).unwrap();
        assert_eq!(pending["effect"], settled["effect"]);
        assert_eq!(settled["cancelled"], true);
        assert_eq!(effects::receipt(&settled).unwrap(), receipt);
        assert_eq!(effects::recover(&mut reopened, run, None).unwrap(), receipt);
        assert!(files::installed(&workspace, &proposal).unwrap());
    }

    #[test]
    fn unsent_runtime_cancellation_survives_reopen_and_allows_new_work() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("repo");
        std::fs::create_dir(&workspace).unwrap();
        let original = workspace.join("note.md");
        std::fs::write(&original, b"actual source").unwrap();
        let dir = root.path().join("work");
        let mut owner = Owner::init(
            &dir,
            &json!({"workId":"note","goal":"Review the note","workspace":workspace,
            "requirements":[],"scope":["note.md"]}),
        )
        .unwrap();
        let task = assignment(
            &json!({"id":"review","stepId":"review","step":"Review note",
            "agent":"codex","model":"default","scope":["note.md"]}),
        )
        .unwrap();
        owner.work.assign(task, false).unwrap();
        owner.save().unwrap();
        let run = effects::publication(0);
        let candidate = root.path().join("revision.txt");
        std::fs::write(&candidate, b"Revised source").unwrap();
        let base = artifact::sha256(&std::fs::read(&original).unwrap());
        let digest = artifact::sha256(&std::fs::read(&candidate).unwrap());
        let proposal = artifact::Proposal::parse(
            json!({"path":"note.md","baseSha256":base,
            "content":std::fs::read_to_string(&candidate).unwrap()}),
            &owner.work.scope,
        )
        .unwrap();
        assert!(match_proposal(&proposal, &json!({"path":"note.md","sha256":digest})).is_ok());
        assert!(
            match_proposal(&proposal, &json!({"path":"revision.txt","sha256":digest})).is_err()
        );
        assert!(match_proposal(&proposal, &json!({"path":"note.md","sha256":base})).is_err());
        let payload = owner.file_binding(0, &proposal);
        assert!(
            effects::publication_pin(&owner, 0, &payload)
                .unwrap()
                .is_none()
        );
        effects::begin(&mut owner, 0, run, &payload).unwrap();
        let pin = effects::inspect(&mut owner, run).unwrap();
        assert_eq!(pin["state"], "yielded");
        drop(owner);
        crate::work_cli::run(&dir, "stop", &json!({"epoch":1})).unwrap();
        crate::work_cli::run(&dir, "resume", &json!({"epoch":2})).unwrap();
        let mut owner = Owner::open(&dir).unwrap();
        assert_eq!(owner.work.epoch, 3);
        assert!(!owner.work.actions[0].reviewed);
        let mut other = payload.clone();
        other["artifact"]["sha256"] = json!(base);
        assert!(effects::withdraw_pin(&mut owner, 0, &other).is_err());
        assert_eq!(effects::inspect(&mut owner, run).unwrap(), pin);
        let closed = effects::withdraw_pin(&mut owner, 0, &payload)
            .unwrap()
            .unwrap();
        assert_eq!(closed["state"], "stopped");
        assert_eq!(
            effects::withdraw_pin(&mut owner, 0, &payload)
                .unwrap()
                .unwrap(),
            closed
        );
        drop(owner);
        let mut owner = Owner::open(&dir).unwrap();
        let cancelled = effects::inspect(&mut owner, run).unwrap();
        assert_eq!(pin["effect"], cancelled["effect"]);
        assert_eq!(cancelled["state"], "stopped");
        assert!(cancelled["outcome"].is_null());
        assert_eq!(owner.work.actions[0].state, State::Stopped);
        assert!(!dir.join("coordination").exists());
        let next = assignment(&json!({"id":"next","stepId":"review","step":"Review note",
            "agent":"codex","model":"default","scope":["note.md"]}))
        .unwrap();
        owner.work.assign(next, false).unwrap();
        owner.save().unwrap();
        drop(owner);
        assert_eq!(
            Owner::open(&dir).unwrap().work.actions[1].state,
            State::Assigned
        );
        assert_eq!(std::fs::read(&original).unwrap(), b"actual source");
    }
}
