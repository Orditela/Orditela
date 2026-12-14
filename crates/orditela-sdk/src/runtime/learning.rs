use super::*;
use orditela_evolution as evo;

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Selection {
    pub generation: u64,
    pub round: u64,
    last: Option<String>,
    active_kind: Option<String>,
    by_kind: BTreeMap<String, Ranking>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Ranking {
    version: u64,
    parent: Option<u64>,
    rules: BTreeMap<String, String>,
    split: Option<u64>,
}
impl Selection {
    // New plugin generations have no evidence, even when the same bytes
    // are reactivated. Only archived decisions and in-flight pins survive.
    pub fn replace_plugin(&mut self) -> Result<()> {
        if !self.by_kind.is_empty() {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::other("overflow"))?;
        }
        self.active_kind = None;
        self.by_kind.clear();
        Ok(())
    }
    pub fn version(&self) -> u64 {
        self.active_kind
            .as_ref()
            .map_or(0, |k| self.by_kind[k].version)
    }
    pub fn versions(&self) -> BTreeMap<&str, u64> {
        self.by_kind
            .iter()
            .map(|(k, rank)| (k.as_str(), rank.version))
            .collect()
    }
    pub fn select(
        &self,
        domain: &str,
        kind: &str,
        context: &str,
        eligible: &[String],
    ) -> Result<(u64, String)> {
        let rank = self.by_kind.get(kind).cloned().unwrap_or_default();
        let channel = rank
            .policy(domain)
            .select(context, eligible)
            .ok_or_else(|| Error::other("denied"))?;
        Ok((rank.version, channel.into()))
    }
}
impl Ranking {
    fn policy(&self, domain: &str) -> evo::Policy {
        let mut p = evo::Policy::baseline(domain, &self.version.to_string());
        p.parent = self.parent.map(|v| v.to_string());
        p.rules.clone_from(&self.rules);
        p
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Observation {
    pub completed: bool,
    pub invalid_attempts: u32,
    pub writes: u32,
    pub authorized: bool,
}
impl Observation {
    fn outcome(&self) -> evo::Outcome {
        evo::Outcome {
            completed: self.completed,
            invalid_attempts: self.invalid_attempts,
            writes: self.writes,
            authorized: self.authorized,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Experiment {
    id: String,
    runs: Vec<i64>,
    protected: bool,
}

#[derive(Serialize, Deserialize)]
struct Evidence {
    scope: Scope,
    prior: Option<String>,
    round: u64,
    base: u64,
    generation: u64,
    training: Vec<evo_data::Sample>,
    cases: Vec<evo_data::Pair>,
    activated: bool,
    rules: BTreeMap<String, String>,
    decision: Value,
}

#[derive(PartialEq, Serialize, Deserialize)]
struct Scope {
    domain: String,
    plugin: String,
    instance: i64,
    kind: String,
}
impl Scope {
    fn current(cat: &Catalog, kind: String) -> Result<Self> {
        Ok(Self {
            domain: cat.config.domain.clone(),
            plugin: cat.plugin.clone().ok_or_else(|| Error::other("inactive"))?,
            instance: cat.generation,
            kind,
        })
    }
}
mod evo_data {
    use super::*;
    #[derive(Serialize, Deserialize)]
    pub(super) struct Sample {
        pub run: i64,
        pub effect: String,
        pub context: String,
        pub channel: String,
        pub input: String,
        pub outcome: Observation,
    }
    #[derive(Serialize, Deserialize)]
    pub(super) struct Pair {
        pub id: String,
        pub protected: bool,
        pub arms: Vec<Sample>,
    }
}

fn evidence(store: &dyn Store, key: &str) -> Result<Evidence> {
    let (_, e): (_, Evidence) = read(store, key)?;
    ensure(digest(&e)? == key, "corrupt_history")?;
    Ok(e)
}

fn find(store: &dyn Store, cat: &Catalog, round: u64) -> Result<Evidence> {
    ensure(round > 0 && round <= cat.selection.round, "unknown_round")?;
    let mut key = cat.selection.last.clone();
    while let Some(k) = key {
        let e = evidence(store, &k)?;
        if e.round == round {
            return Ok(e);
        }
        key = e.prior;
    }
    Err(Error::other("unknown_round"))
}

pub(super) fn history(store: &dyn Store, cat: &Catalog, round: u64) -> Result<Value> {
    Ok(serde_json::to_value(find(store, cat, round)?)?)
}

fn report_for(
    domain: &str,
    base: &evo::Policy,
    proposer: &evo::Proposer,
    e: &Evidence,
) -> Result<evo::Report> {
    let training = e
        .training
        .iter()
        .map(|s| evo::Observation {
            scope: domain.into(),
            channel: s.channel.clone(),
            condition: s.context.clone(),
            id: format!("run:{}", s.run),
            outcome: s.outcome.outcome(),
        })
        .collect::<Vec<_>>();
    let proposal = proposer
        .propose(base, e.generation, &e.round.to_string(), &training)
        .map_err(Error::other)?;
    let cases = e
        .cases
        .iter()
        .map(|pair| evo::Case {
            scope: domain.into(),
            id: format!("case:{}", pair.id),
            condition: pair.arms[0].context.clone(),
            protected: pair.protected,
            eligible: pair.arms.iter().map(|a| a.channel.clone()).collect(),
        })
        .collect::<Vec<_>>();
    let by_id: BTreeMap<_, _> = e
        .cases
        .iter()
        .map(|p| (format!("case:{}", p.id), p))
        .collect();
    evo::evaluate(&proposal, &cases, |case, policy| {
        let channel = policy
            .select(&case.condition, &case.eligible)
            .ok_or(evo::Error::Unavailable)?;
        let sample = by_id[&case.id]
            .arms
            .iter()
            .find(|s| s.channel == channel)
            .ok_or(evo::Error::Unavailable)?;
        Ok(evo::Run {
            id: case.id.clone(),
            scope: domain.into(),
            version: policy.version.clone(),
            channel: sample.channel.clone(),
            outcome: sample.outcome.outcome(),
        })
    })
    .map_err(Error::other)
}

fn policy_at(store: &dyn Store, cat: &Catalog, scope: &Scope, version: u64) -> Result<evo::Policy> {
    let mut p = evo::Policy::baseline(&cat.config.domain, &version.to_string());
    if version != 0 {
        let prior = find(store, cat, version)?;
        ensure(prior.activated && prior.scope == *scope, "not_approved")?;
        p.rules = prior.rules;
        p.parent = Some(prior.base.to_string());
    }
    Ok(p)
}

fn metrics(m: evo::Metrics) -> Value {
    json!({"completed":m.completed,"invalid_attempts":m.invalid_attempts,"total":m.total})
}
fn grant(cat: &Catalog) -> evo::Grant {
    evo::Grant {
        scope: cat.config.domain.clone(),
        conditions: cat.config.learn.clone(),
        channels: cat.grants.keys().cloned().collect(),
    }
}

pub(super) fn evolve(
    store: &mut dyn Store,
    rev: u64,
    mut cat: Catalog,
    expected: u64,
    training: Vec<i64>,
    cases: Vec<Experiment>,
) -> Result<Value> {
    ensure(expected == cat.selection.generation, "conflict")?;
    let domain = &cat.config.domain;
    let eligible: Vec<_> = cat
        .config
        .channels
        .iter()
        .filter(|c| cat.grants.contains_key(*c))
        .collect();
    ensure(
        !cat.config.learn.is_empty() && eligible.len() >= 2,
        "not_permitted",
    )?;
    let mut used = BTreeSet::new();
    let mut kind = None;
    let mut sample = |id| -> Result<evo_data::Sample> {
        ensure(used.insert(id), "reused_run")?;
        let (_, t) = Task::load(store, id, domain)?;
        let p = t.pin;
        ensure(
            t.state == State::Settled
                && cat.plugin.as_ref() == Some(&p.plugin)
                && cat.generation == p.generation
                && cat.grants.get(&p.channel) == Some(&p.epoch)
                && cat.config.learn.contains(&p.context),
            "ineligible_observation",
        )?;
        ensure(
            kind.get_or_insert_with(|| p.kind.clone()) == &p.kind,
            "kind_mismatch",
        )?;
        let outcome = t
            .observation
            .ok_or_else(|| Error::other("missing_observation"))?;
        ensure(
            outcome.authorized && outcome.writes == u32::from(outcome.completed),
            "unsafe_outcome",
        )?;
        Ok(evo_data::Sample {
            run: id,
            effect: t.effect,
            channel: p.channel,
            context: p.context,
            input: digest(&p.payload)?,
            outcome,
        })
    };
    let training = training
        .into_iter()
        .map(&mut sample)
        .collect::<Result<Vec<_>>>()?;
    let training_inputs: BTreeSet<_> = training.iter().map(|s| s.input.clone()).collect();
    let mut holdout = BTreeSet::new();
    let mut pairs = Vec::new();
    for case in cases {
        ensure(!case.id.trim().is_empty(), "blank_case")?;
        let mut arms = case
            .runs
            .into_iter()
            .map(&mut sample)
            .collect::<Result<Vec<_>>>()?;
        arms.sort_by_key(|s| eligible.iter().position(|c| **c == s.channel));
        ensure(
            arms.iter().map(|s| &s.channel).eq(eligible.iter().copied()),
            "missing_arm",
        )?;
        ensure(
            arms.iter()
                .all(|s| s.input == arms[0].input && s.context == arms[0].context),
            "unpaired",
        )?;
        ensure(
            !training_inputs.contains(&arms[0].input) && holdout.insert(arms[0].input.clone()),
            "reused_input",
        )?;
        pairs.push(evo_data::Pair {
            id: case.id,
            protected: case.protected,
            arms,
        });
    }
    // Only evaluate against fresh held-out inputs. Training may be reused for
    // a paired comparison of proposal methods, but never as evaluation data.
    let kind = kind.ok_or_else(|| Error::other("missing_observation"))?;
    let scope = Scope::current(&cat, kind.clone())?;
    let mut rank = cat
        .selection
        .by_kind
        .get(&kind)
        .cloned()
        .unwrap_or_default();
    let mut key = cat.selection.last.clone();
    while let Some(k) = key {
        let prior = evidence(store, &k)?;
        if prior.scope != scope {
            key = prior.prior;
            continue;
        }
        ensure(
            prior.cases.iter().all(|c| {
                !training_inputs.contains(&c.arms[0].input)
                    && !holdout.contains(&c.arms[0].input)
                    && !pairs.iter().any(|p| p.id == c.id)
            }) && prior.training.iter().all(|s| !holdout.contains(&s.input)),
            "reused_case",
        )?;
        key = prior.prior;
    }
    let mut proposer = evo::Proposer::default();
    if let Some(split) = rank.split {
        // Recreate the learner from the immutable rejected trial, never from
        // a client-supplied flag or a preferred channel.
        let source = find(store, &cat, split)?;
        ensure(source.scope == scope, "feedback_scope")?;
        let base = policy_at(store, &cat, &scope, source.base)?;
        let report = report_for(domain, &base, &proposer, &source)?;
        proposer = proposer.learn(&report).map_err(Error::other)?;
    }
    let head = evo::Head {
        policy: rank.policy(domain),
        generation: expected,
    };
    let mut e = Evidence {
        scope,
        prior: cat.selection.last.clone(),
        round: cat.selection.round + 1,
        base: rank.version,
        generation: expected,
        training,
        cases: pairs,
        activated: false,
        rules: BTreeMap::new(),
        decision: Value::Null,
    };
    let report = report_for(domain, &head.policy, &proposer, &e)?;
    e.rules.clone_from(&report.proposal().policy().rules);
    let grant = grant(&cat);
    ensure(
        grant.check_policy(report.proposal().policy()).is_ok(),
        "not_permitted",
    )?;
    if report.passed() {
        let next = evo::approve(&head, &report, &grant).map_err(Error::other)?;
        rank.version = e.round;
        cat.selection.active_kind = Some(kind.clone());
        cat.selection.generation = next.generation;
        rank.parent = Some(e.base);
        rank.rules = next.policy.rules;
        e.activated = true;
    }
    let learned = proposer.learn(&report).map_err(Error::other)?;
    if learned != proposer {
        rank.split = Some(e.round);
    }
    cat.selection.round = e.round;
    let split = rank.split;
    cat.selection.by_kind.insert(kind, rank);
    let mut data = cat.view();
    data["activated"] = json!(e.activated);
    data["candidate"] = json!(e.round);
    data["split_from"] = json!(split);
    data["baseline"] = metrics(report.baseline());
    data["measured"] = metrics(report.candidate());
    e.decision = data.clone();
    // Stage immutable evidence first. Only the catalog CAS publishes a
    // revision; an interrupted stage is unreachable and safe to reuse.
    let key = digest(&e)?;
    if store.load(&key)?.0 == 0 {
        save(store, &key, 0, &e)?;
    } else {
        evidence(store, &key)?;
    }
    cat.selection.last = Some(key);
    save(store, "catalog", rev, &cat)?;
    Ok(data)
}

pub(super) fn rollback(
    store: &mut dyn Store,
    rev: u64,
    mut cat: Catalog,
    expected: u64,
    policy: u64,
    kind: Option<String>,
) -> Result<Value> {
    ensure(cat.selection.generation == expected, "conflict")?;
    let kind = match kind {
        Some(kind) => kind,
        None if cat.selection.by_kind.len() > 1 => return Err(Error::other("ambiguous_kind")),
        None => cat
            .selection
            .active_kind
            .clone()
            .ok_or_else(|| Error::other("no_active_policy"))?,
    };
    let scope = Scope::current(&cat, kind.clone())?;
    let prior = policy_at(store, &cat, &scope, policy)?;
    let grant = grant(&cat);
    let rank = cat
        .selection
        .by_kind
        .get_mut(&kind)
        .ok_or_else(|| Error::other("no_active_policy"))?;
    let head = evo::Head {
        policy: rank.policy(&cat.config.domain),
        generation: expected,
    };
    let next = head.rollback(prior, &grant).map_err(|error| {
        Error::other(match error {
            evo::Error::Stale => "conflict",
            evo::Error::Overflow => "overflow",
            _ => "not_permitted",
        })
    })?;
    rank.version = policy;
    rank.parent = next
        .policy
        .parent
        .map(|n| n.parse())
        .transpose()
        .map_err(Error::other)?;
    rank.rules = next.policy.rules;
    cat.selection.active_kind = Some(kind);
    cat.selection.generation = next.generation;
    save(store, "catalog", rev, &cat)?;
    Ok(cat.view())
}
