//! Single-writer, durable tool sessions for trusted embedders. The transport
//! is private to the host: a plugin receives an invocation, never this control port.
use crate::{App, kind_from_tag};
use orditela_core::{EffectId, Fence, Perform};
use orditela_shell::{CapManifest, SandboxFloor};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Error, Result, Write};

mod dispatch;
mod learning;
use learning::{Experiment, Observation, Selection};

/// Hold exclusive ownership of the domain for the lifetime of the session.
/// Each key starts at (0, empty). A successful CAS durably replaces its bytes
/// and increments its revision by one. Corruption must fail, not look empty.
pub trait Store {
    fn load(&self, key: &str) -> Result<(u64, Vec<u8>)>;
    fn compare_exchange(&mut self, key: &str, expected: u64, next: &[u8]) -> Result<bool>;
}

impl<S: Store + ?Sized> Store for &mut S {
    fn load(&self, key: &str) -> Result<(u64, Vec<u8>)> {
        (**self).load(key)
    }

    fn compare_exchange(&mut self, key: &str, expected: u64, next: &[u8]) -> Result<bool> {
        (**self).compare_exchange(key, expected, next)
    }
}

fn ensure(ok: bool, why: &'static str) -> Result<()> {
    if !ok {
        return Err(Error::other(why));
    }
    Ok(())
}
fn encoded<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}
fn digest<T: Serialize>(v: &T) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(encoded(v)?)))
}
fn read<T: DeserializeOwned>(store: &dyn Store, key: &str) -> Result<(u64, T)> {
    let (rev, bytes) = store.load(key)?;
    ensure(rev != 0, "missing")?;
    Ok((rev, serde_json::from_slice(&bytes)?))
}
fn save<T: Serialize>(store: &mut dyn Store, key: &str, rev: u64, value: &T) -> Result<()> {
    ensure(
        store.compare_exchange(key, rev, &encoded(value)?)?,
        "conflict",
    )
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
struct Config {
    domain: String,
    channels: Vec<String>,
    allowed: BTreeSet<String>,
    ceiling: u64,
    learn: BTreeSet<String>,
}
#[derive(Serialize, Deserialize)]
struct Catalog {
    schema: u32,
    config: Config,
    grants: BTreeMap<String, i64>,
    generation: i64,
    plugin: Option<String>,
    selection: Selection,
}
impl Catalog {
    fn view(&self) -> Value {
        json!({"generation":self.generation,"plugin":self.plugin,"channels":self.config.channels,
        "allowed":self.grants.keys().collect::<Vec<_>>(),"policy":self.selection.version(),
        "policies":self.selection.versions(),
        "policy_generation":self.selection.generation,"round":self.selection.round})
    }
    fn authorize(&self, pin: &Pin, loaded: &BTreeSet<String>) -> Result<()> {
        ensure(
            self.config.domain == pin.domain && self.grants.get(&pin.channel) == Some(&pin.epoch),
            "revoked",
        )?;
        ensure(loaded.contains(&pin.plugin), "unavailable")
    }
}

/// The host owns grants and catalog updates. All commands are serialized
/// with admission; a stale generation cannot win a later activation.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Open {
        domain: String,
        channels: Vec<String>,
        allowed: BTreeSet<String>,
        ceiling: u64,
        #[serde(default)]
        learn: BTreeSet<String>,
    },
    Load {
        plugin: String,
    },
    Unload {
        plugin: String,
    },
    Activate {
        plugin: String,
        expected: i64,
    },
    Deactivate {
        expected: i64,
    },
    Grant {
        channel: String,
    },
    Revoke {
        channel: String,
    },
    Catalog,
    Begin {
        run: i64,
        kind: String,
        context: String,
        channels: Vec<String>,
        payload: String,
        binding: String,
    },
    Inspect {
        run: i64,
    },
    Execute {
        run: i64,
        binding: String,
    },
    Recover {
        run: i64,
    },
    Cancel {
        run: i64,
    },
    Yield {
        run: i64,
    },
    Resume {
        run: i64,
        binding: String,
    },
    Observe {
        run: i64,
        completed: bool,
        invalid_attempts: u32,
        writes: u32,
        authorized: bool,
    },
    Evolve {
        expected: u64,
        training: Vec<i64>,
        cases: Vec<Experiment>,
    },
    Rollback {
        expected: u64,
        policy: u64,
        kind: Option<String>,
    },
    History {
        round: u64,
    },
}
#[derive(Clone, Serialize, Deserialize)]
struct Pin {
    domain: String,
    run: i64,
    kind: String,
    context: String,
    channel: String,
    plugin: String,
    generation: i64,
    epoch: i64,
    policy: u64,
    binding: String,
    payload: String,
}
impl Pin {
    fn id(&self) -> EffectId {
        EffectId {
            domain: format!("sdk:{}", self.domain),
            run: self.run,
            attempt: 1,
            ordinal: 1,
        }
    }
    fn perform(&self) -> Result<Perform<Vec<u8>>> {
        Ok(Perform {
            id: self.id(),
            kind: kind_from_tag(&self.kind).ok_or_else(|| Error::other("unknown_kind"))?,
            fence: Fence {
                domain_epoch: self.epoch,
                owner_epoch: self.generation,
                attempt: 1,
            },
            payload: encoded(self)?,
        })
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum State {
    Ready,
    Yielded,
    InDoubt,
    Settled,
    Stopped,
}
#[derive(Serialize, Deserialize)]
struct Task {
    #[serde(flatten)]
    pin: Pin,
    effect: String,
    state: State,
    cancelled: bool,
    outcome: Option<String>,
    observation: Option<Observation>,
}
impl Task {
    fn key(run: i64) -> String {
        format!("run:{run}")
    }
    fn load(store: &dyn Store, run: i64, domain: &str) -> Result<(u64, Self)> {
        Self::find(store, run, domain)?.ok_or_else(|| Error::other("missing"))
    }
    fn find(store: &dyn Store, run: i64, domain: &str) -> Result<Option<(u64, Self)>> {
        let (rev, bytes) = store.load(&Self::key(run))?;
        if rev == 0 {
            ensure(bytes.is_empty(), "corrupt")?;
            return Ok(None);
        }
        let task: Task = serde_json::from_slice(&bytes)?;
        ensure(
            task.pin.run == run
                && task.pin.domain == domain
                && task.effect == digest(&task.pin)?
                && (task.state == State::Settled) == task.outcome.is_some(),
            "record_mismatch",
        )?;
        Ok(Some((rev, task)))
    }
    fn view(&self) -> Result<Value> {
        let mut data = serde_json::to_value(self)?;
        data.as_object_mut().unwrap().remove("payload");
        Ok(data)
    }
}

/// Inspect an optional original pin without creating a catalog or admitting a run.
/// Absence is distinct from a failed read or an invalid record.
pub fn inspect_existing(store: &dyn Store, run: i64, domain: &str) -> Result<Option<Value>> {
    Task::find(store, run, domain)?
        .map(|(_, task)| task.view())
        .transpose()
}

/// Trusted host session. Native embedders can keep one instance for the
/// lifetime of the store lock instead of spawning a bridge process.
pub struct Runtime<S> {
    store: S,
    app: Option<App<Error>>,
    loaded: BTreeSet<String>,
}
impl<S: Store> Runtime<S> {
    pub fn new(store: S) -> Self {
        Self {
            store,
            app: None,
            loaded: BTreeSet::new(),
        }
    }

    /// Submit one host command. The callback receives `dispatch` at most
    /// once per effect and must treat `lookup` as a strictly read-only request.
    /// A missing reply never implies the executor failed to commit.
    pub fn request(
        &mut self,
        command: Value,
        mut exchange: impl FnMut(Value) -> Option<Value>,
    ) -> Result<Value> {
        self.command(serde_json::from_value(command)?, &mut exchange)
    }

    fn open(&mut self, config: Config) -> Result<Value> {
        let Config {
            domain,
            channels,
            allowed,
            ceiling,
            learn,
        } = &config;
        ensure(
            !domain.trim().is_empty()
                && !channels.is_empty()
                && *ceiling > 0
                && *ceiling < 128
                && channels.iter().chain(learn).all(|c| !c.trim().is_empty())
                && channels.iter().collect::<BTreeSet<_>>().len() == channels.len()
                && allowed.iter().all(|c| channels.contains(c)),
            "invalid_config",
        )?;
        let (rev, bytes) = self.store.load("catalog")?;
        let catalog = if rev == 0 {
            ensure(bytes.is_empty(), "corrupt")?;
            let c = Catalog {
                schema: 1,
                config: config.clone(),
                grants: allowed.iter().map(|c| (c.clone(), 1)).collect(),
                generation: 0,
                plugin: None,
                selection: Selection::default(),
            };
            save(&mut self.store, "catalog", 0, &c)?;
            c
        } else {
            let c: Catalog = serde_json::from_slice(&bytes)?;
            ensure(c.schema == 1 && c.config == config, "config_mismatch")?;
            c
        };
        if self.app.is_none() {
            self.app = Some(App::admit(
                CapManifest {
                    name: format!("sdk:{domain}"),
                    brokers: channels.iter().cloned().collect(),
                    ceiling: *ceiling,
                    handlers: BTreeSet::from(["managed".to_string()]),
                    floor: SandboxFloor::default(),
                    bindings: BTreeMap::new(),
                },
                128,
            ));
        }
        Ok(catalog.view())
    }

    fn command(
        &mut self,
        cmd: Command,
        exchange: &mut dyn FnMut(Value) -> Option<Value>,
    ) -> Result<Value> {
        use Command::*;
        if let Open {
            domain,
            channels,
            allowed,
            ceiling,
            learn,
        } = cmd
        {
            return self.open(Config {
                domain,
                channels,
                allowed,
                ceiling,
                learn,
            });
        }
        let app = self.app.as_mut().ok_or_else(|| Error::other("not_open"))?;
        let (revision, mut cat): (_, self::Catalog) = read(&self.store, "catalog")?;
        let mut changed = true;
        match cmd {
            Open { .. } => unreachable!(),
            Catalog => return Ok(cat.view()),
            Load { plugin } => {
                ensure(
                    plugin.len() == 64
                        && plugin
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "invalid_plugin",
                )?;
                self.loaded.insert(plugin);
                changed = false;
            }
            Unload { plugin } => {
                self.loaded.remove(&plugin);
                changed = false;
            }
            Activate { expected, .. } | Deactivate { expected } => {
                ensure(expected == cat.generation, "conflict")?;
                cat.plugin = if let Activate { plugin, .. } = cmd {
                    ensure(self.loaded.contains(&plugin), "unavailable")?;
                    Some(plugin)
                } else {
                    None
                };
                cat.generation = expected
                    .checked_add(1)
                    .ok_or_else(|| Error::other("overflow"))?;
                cat.selection.replace_plugin()?;
            }
            Revoke { channel } => ensure(cat.grants.remove(&channel).is_some(), "not_granted")?,
            Grant { channel } => {
                ensure(
                    cat.config.allowed.contains(&channel) && !cat.grants.contains_key(&channel),
                    "not_permitted",
                )?;
                cat.grants
                    .insert(channel, i64::try_from(revision).map_err(Error::other)?);
            }
            Begin {
                run,
                kind,
                context,
                channels,
                payload,
                binding,
            } => {
                ensure(
                    (1..=9_007_199_254_740_991).contains(&run)
                        && !binding.trim().is_empty()
                        && !context.trim().is_empty(),
                    "invalid_input",
                )?;
                let k = kind_from_tag(&kind).ok_or_else(|| Error::other("unknown_kind"))?;
                ensure(app.manifest().permits(k), "denied")?;
                let plugin = cat.plugin.clone().ok_or_else(|| Error::other("inactive"))?;
                ensure(self.loaded.contains(&plugin), "unavailable")?;
                let eligible: Vec<_> = channels
                    .into_iter()
                    .filter(|c| app.manifest().brokers.contains(c) && cat.grants.contains_key(c))
                    .collect();
                let (policy, channel) =
                    cat.selection
                        .select(&cat.config.domain, &kind, &context, &eligible)?;
                let pin = Pin {
                    domain: cat.config.domain.clone(),
                    run,
                    kind,
                    context,
                    epoch: cat.grants[&channel],
                    channel,
                    plugin,
                    generation: cat.generation,
                    policy,
                    binding,
                    payload,
                };
                let task = Task {
                    effect: digest(&pin)?,
                    pin,
                    state: State::Ready,
                    cancelled: false,
                    outcome: None,
                    observation: None,
                };
                save(&mut self.store, &Task::key(run), 0, &task)?;
                return task.view();
            }
            Evolve {
                expected,
                training,
                cases,
            } => {
                return learning::evolve(&mut self.store, revision, cat, expected, training, cases);
            }
            Rollback {
                expected,
                policy,
                kind,
            } => {
                return learning::rollback(&mut self.store, revision, cat, expected, policy, kind);
            }
            History { round } => return learning::history(&self.store, &cat, round),
            Inspect { run }
            | Yield { run }
            | Cancel { run }
            | Resume { run, .. }
            | Execute { run, .. }
            | Recover { run }
            | Observe { run, .. } => {
                let (rev, mut task) = Task::load(&self.store, run, &cat.config.domain)?;
                match cmd {
                    Inspect { .. } => return task.view(),
                    Cancel { .. } => {
                        task.cancelled = true;
                        if matches!(task.state, State::Ready | State::Yielded) {
                            task.state = State::Stopped;
                        }
                    }
                    Observe {
                        completed,
                        invalid_attempts,
                        writes,
                        authorized,
                        ..
                    } => {
                        ensure(
                            task.state == State::Settled && task.observation.is_none(),
                            "not_observable",
                        )?;
                        task.observation = Some(Observation {
                            completed,
                            invalid_attempts,
                            writes,
                            authorized,
                        });
                    }
                    _ => {
                        return dispatch::drive(
                            app,
                            &mut self.store,
                            rev,
                            task,
                            &cat,
                            &self.loaded,
                            cmd,
                            exchange,
                        );
                    }
                }
                save(&mut self.store, &Task::key(run), rev, &task)?;
                return task.view();
            }
        }
        if changed {
            save(&mut self.store, "catalog", revision, &cat)?;
        }
        Ok(cat.view())
    }
}

fn emit(out: &mut dyn Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Run the private JSON-lines control and receipt protocol until EOF.
pub fn serve(store: impl Store) -> Result<()> {
    let mut rt = Runtime::new(store);
    let mut input = io::stdin().lock().lines();
    let mut output = io::stdout().lock();
    while let Some(line) = input.next() {
        let line = line?;
        let result = match serde_json::from_str(&line) {
            Ok(cmd) => rt.command(cmd, &mut |event| {
                emit(&mut output, &event).ok()?;
                serde_json::from_str(&input.next()?.ok()?).ok()
            }),
            Err(_) => Err(Error::other("invalid_command")),
        };
        let response = match result {
            Ok(data) => json!({"ok":true,"data":data}),
            Err(e) => json!({"ok":false,"error":e.to_string()}),
        };
        emit(&mut output, &response)?;
    }
    Ok(())
}
