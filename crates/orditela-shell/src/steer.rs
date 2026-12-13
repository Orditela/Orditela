//! `Steer`: the interactive breakpoint before effect commit. When the
//! host arms steering, every performed effect parks inside the
//! `SteerHandler` — before any external side effect — until an ADP
//! client resolves it `Resume` (dispatch continues down the stack) or
//! `Deny` (the effect is refused before commit). Disarming resolves
//! every parked effect as `Resume`.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex};

use orditela_core::{Disposition, EffectHandler, Next, Perform};

/// What an ADP client decided for a parked effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Continue the dispatch down the remaining handler stack.
    Resume,
    /// Refuse the effect before any external commit.
    Deny,
}

#[derive(Default)]
struct State {
    armed: bool,
    /// effect keys parked inside the handler right now
    parked: BTreeSet<String>,
    /// effect key -> decision already delivered
    decisions: BTreeMap<String, Decision>,
}

/// The shared steering point: the ADP server arms and resolves parked
/// effects; the handler parks and waits.
#[derive(Default)]
pub struct Steer {
    state: Mutex<State>,
    wake: Condvar,
}

impl Steer {
    /// The key identifying an effect to steer: `domain.run.attempt.ordinal`.
    pub fn key<P>(perform: &Perform<P>) -> String {
        let id = &perform.id;
        format!("{}.{}.{}.{}", id.domain, id.run, id.attempt, id.ordinal)
    }

    /// Arm steering: subsequent performs park for a decision.
    pub fn arm(&self) {
        self.state.lock().unwrap().armed = true;
    }

    /// Disarm steering: performs flow straight through, and every
    /// parked effect resolves `Resume` — nothing is left waiting.
    pub fn disarm(&self) {
        self.state.lock().unwrap().armed = false;
        self.wake.notify_all();
    }

    /// Whether steering currently parks performs.
    pub fn armed(&self) -> bool {
        self.state.lock().unwrap().armed
    }

    /// Whether `key` is parked inside a handler right now.
    pub fn pending(&self, key: &str) -> bool {
        self.state.lock().unwrap().parked.contains(key)
    }

    /// Every effect key parked waiting for a decision.
    pub fn parked(&self) -> Vec<String> {
        self.state.lock().unwrap().parked.iter().cloned().collect()
    }

    /// The ADP decision for a parked effect.
    pub fn decide(&self, key: &str, decision: Decision) {
        self.state
            .lock()
            .unwrap()
            .decisions
            .insert(key.to_owned(), decision);
        self.wake.notify_all();
    }

    /// Park `key` until a decision arrives or steering disarms.
    /// `Some(decision)` when steered; `None` when disarmed (flow
    /// through).
    fn wait(&self, key: &str) -> Option<Decision> {
        let mut state = self.state.lock().unwrap();
        state.parked.insert(key.to_owned());
        let decision = loop {
            if !state.armed {
                break None;
            }
            if let Some(decision) = state.decisions.get(key) {
                break Some(*decision);
            }
            state = self.wake.wait(state).unwrap();
        };
        state.parked.remove(key);
        decision
    }
}

/// The effect-dispatch side of [`Steer`]: parks each performed effect
/// before commit while steering is armed.
pub struct SteerHandler<E> {
    steer: std::sync::Arc<Steer>,
    error: std::marker::PhantomData<E>,
}

impl<E> SteerHandler<E> {
    /// A handler bound to the shared steering point.
    pub fn new(steer: std::sync::Arc<Steer>) -> Self {
        Self {
            steer,
            error: std::marker::PhantomData,
        }
    }
}

impl<P, R, E> EffectHandler<P, R> for SteerHandler<E> {
    type Error = E;

    fn handle(
        &mut self,
        perform: &Perform<P>,
        next: Next<'_, P, R, Self::Error>,
    ) -> Result<Disposition<R>, Self::Error> {
        let key = Steer::key(perform);
        match self.steer.wait(&key) {
            Some(Decision::Deny) => Ok(Disposition::Denied),
            Some(Decision::Resume) | None => next(perform),
        }
    }
}
