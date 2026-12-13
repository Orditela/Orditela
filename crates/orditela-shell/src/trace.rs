//! OTel-compatible structured tracing with a W3C `traceparent` causal
//! backbone. Every perform opens a [`SpanRecord`] carrying a W3C
//! `traceId`/`spanId` pair and a `parentSpanId` link, so the ADP trace
//! stream is a causal flow rather than a flat log. Records cross the
//! public/diagnostic boundary through a [`Redactor`] that strips
//! credential-shaped values and machine-local paths.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orditela_core::EffectId;

use crate::cap::{hex_decode, hex_encode};

/// A W3C `traceId`: 128 bits, rendered lowercase hex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceId(pub [u8; 16]);

/// A W3C `spanId`: 64 bits, rendered lowercase hex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanId(pub [u8; 8]);

/// The W3C trace context of one span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanContext {
    pub trace: TraceId,
    pub span: SpanId,
    /// Whether the trace is sampled (`traceparent` flag `01`).
    pub sampled: bool,
}

impl SpanContext {
    /// The W3C `traceparent` rendering: `00-<traceId>-<spanId>-<flags>`.
    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{}",
            hex_encode(&self.trace.0),
            hex_encode(&self.span.0),
            if self.sampled { "01" } else { "00" },
        )
    }

    /// Parse a `traceparent` value back into a context.
    pub fn parse(traceparent: &str) -> Option<Self> {
        let parts: Vec<&str> = traceparent.split('-').collect();
        let ["00", trace, span, flags] = parts.as_slice() else {
            return None;
        };
        let trace: [u8; 16] = hex_decode(trace)?.try_into().ok()?;
        let span: [u8; 8] = hex_decode(span)?.try_into().ok()?;
        Some(SpanContext {
            trace: TraceId(trace),
            span: SpanId(span),
            sampled: flags.ends_with('1'),
        })
    }
}

/// Process-local id mint. Trace and span ids need uniqueness, not
/// secrecy: a SplitMix64 stream seeded once from time and pid supplies
/// both, so a replayed or restarted host still mints distinct contexts.
pub struct Ids {
    state: AtomicU64,
}

impl Default for Ids {
    fn default() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let seed = nanos ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15;
        Self {
            state: AtomicU64::new(seed),
        }
    }
}

impl Ids {
    fn next(&self) -> u64 {
        // SplitMix64: add the golden-gamma constant, then mix.
        let z = self
            .state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Mint a root context: fresh trace and span ids.
    pub fn root(&self) -> SpanContext {
        let mut trace = [0u8; 16];
        for chunk in trace.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes());
        }
        SpanContext {
            trace: TraceId(trace),
            span: SpanId(self.next().to_be_bytes()),
            sampled: true,
        }
    }

    /// Mint a child context in `parent`'s trace.
    pub fn child(&self, parent: &SpanContext) -> SpanContext {
        SpanContext {
            trace: parent.trace,
            span: SpanId(self.next().to_be_bytes()),
            sampled: parent.sampled,
        }
    }
}

/// The settled meaning of a recorded span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The span is open inside the dispatch stack.
    Open,
    /// The terminal handler dispatched and settled the effect.
    Dispatched,
    /// The dispatch reply was lost; the effect is `InDoubt`.
    InDoubt,
    /// The stack refused the effect before external dispatch.
    Denied,
    /// The effect suspended on a wake condition.
    Yielded,
}

impl Outcome {
    pub fn tag(self) -> &'static str {
        match self {
            Outcome::Open => "open",
            Outcome::Dispatched => "dispatched",
            Outcome::InDoubt => "indoubt",
            Outcome::Denied => "denied",
            Outcome::Yielded => "yielded",
        }
    }

    fn from(tag: &str) -> Option<Self> {
        match tag {
            "open" => Some(Outcome::Open),
            "dispatched" => Some(Outcome::Dispatched),
            "indoubt" => Some(Outcome::InDoubt),
            "denied" => Some(Outcome::Denied),
            "yielded" => Some(Outcome::Yielded),
            _ => None,
        }
    }
}

/// One recorded span: the trace record ADP serves for inspection and
/// replay, with the effect identity it belongs to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpanRecord {
    /// The stream's monotonic sequence — the reattach cursor.
    pub seq: u64,
    /// The W3C context of this span.
    pub context: SpanContext,
    /// The causal parent (`parentSpanId`); `None` on a run root.
    pub parent: Option<SpanId>,
    /// The span name (the effect kind or `run-root`).
    pub name: String,
    /// The effect this span covers; `None` on structural spans.
    pub effect: Option<EffectId>,
    /// OTel-shaped attributes, already redacted.
    pub attributes: BTreeMap<String, String>,
    /// The settled outcome once the span closed.
    pub outcome: Outcome,
}

impl SpanRecord {
    /// The flat line encoding: `SPAN <seq> <traceparent> <parent|- >
    /// <hexname> <effect|- > <outcome> <hexk>=<hexv> ...` — the effect
    /// field is `run.attempt.ordinal` or `-`.
    pub fn encode(&self) -> String {
        let parent = self
            .parent
            .map(|span| hex_encode(&span.0))
            .unwrap_or_else(|| "-".to_owned());
        let effect = self
            .effect
            .as_ref()
            .map(|id| format!("{}.{}.{}", id.run, id.attempt, id.ordinal))
            .unwrap_or_else(|| "-".to_owned());
        let mut out = format!(
            "SPAN {} {} {} {} {} {}",
            self.seq,
            self.context.traceparent(),
            parent,
            hex_encode(self.name.as_bytes()),
            effect,
            self.outcome.tag(),
        );
        for (key, value) in &self.attributes {
            out.push_str(&format!(
                " {}={}",
                hex_encode(key.as_bytes()),
                hex_encode(value.as_bytes())
            ));
        }
        out
    }

    /// The inverse of [`SpanRecord::encode`]; malformed is `None`.
    pub fn decode(domain: &str, line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.split(' ').collect();
        let (head, attrs) = parts.split_at(parts.len().min(7));
        let ["SPAN", seq, traceparent, parent, name, effect, outcome] = head else {
            return None;
        };
        let parent = if *parent == "-" {
            None
        } else {
            let bytes: [u8; 8] = hex_decode(parent)?.try_into().ok()?;
            Some(SpanId(bytes))
        };
        let effect = if *effect == "-" {
            None
        } else {
            let ids: Vec<&str> = effect.split('.').collect();
            let [run, attempt, ordinal] = ids.as_slice() else {
                return None;
            };
            Some(EffectId {
                domain: domain.to_owned(),
                run: run.parse().ok()?,
                attempt: attempt.parse().ok()?,
                ordinal: ordinal.parse().ok()?,
            })
        };
        let mut attributes = BTreeMap::new();
        for pair in attrs {
            let (key, value) = pair.split_once('=')?;
            attributes.insert(
                String::from_utf8(hex_decode(key)?).ok()?,
                String::from_utf8(hex_decode(value)?).ok()?,
            );
        }
        Some(SpanRecord {
            seq: seq.parse().ok()?,
            context: SpanContext::parse(traceparent)?,
            parent,
            name: String::from_utf8(hex_decode(name)?).ok()?,
            effect,
            attributes,
            outcome: Outcome::from(outcome)?,
        })
    }
}

/// The append-only span log: monotonic sequence, durable encoding,
/// deterministic replay source.
#[derive(Default)]
pub struct SpanLog {
    spans: Vec<SpanRecord>,
}

impl SpanLog {
    /// Record `span`; returns its assigned sequence.
    pub fn record(&mut self, mut span: SpanRecord) -> u64 {
        span.seq = self.spans.len() as u64 + 1;
        let seq = span.seq;
        self.spans.push(span);
        seq
    }

    /// Every recorded span in sequence order.
    pub fn spans(&self) -> &[SpanRecord] {
        &self.spans
    }

    /// Crate-internal close-out: the recorded span's seq and identity
    /// never move, only its outcome and attributes settle.
    pub(crate) fn close(&mut self, seq: u64, span: &SpanRecord) {
        if let Some(record) = self.spans.get_mut(seq as usize - 1) {
            let seq = record.seq;
            *record = span.clone();
            record.seq = seq;
        }
    }

    /// The spans past `seq` — the replay backlog for a reattaching ADP
    /// client.
    pub fn after(&self, seq: u64) -> Vec<SpanRecord> {
        self.spans
            .iter()
            .filter(|span| span.seq > seq)
            .cloned()
            .collect()
    }

    /// The recorded `(EffectId, Effect<Vec<u8>>)` pairs of a run — the
    /// deterministic-replay trace: `Settled` effects carry their
    /// outcome payload, `InDoubt` spans carry their identity.
    pub fn trace(&self) -> BTreeMap<EffectId, orditela_core::Effect<Vec<u8>>> {
        let mut trace = BTreeMap::new();
        for span in &self.spans {
            let Some(effect) = span.effect.clone() else {
                continue;
            };
            match span.outcome {
                Outcome::Dispatched => {
                    let outcome = span
                        .attributes
                        .get("outcome")
                        .and_then(|text| hex_decode(text))
                        .unwrap_or_default();
                    trace.insert(
                        effect.clone(),
                        orditela_core::Effect::Settled(orditela_core::Receipt {
                            id: effect,
                            outcome,
                        }),
                    );
                }
                Outcome::InDoubt => {
                    trace.insert(effect.clone(), orditela_core::Effect::InDoubt(effect));
                }
                _ => {}
            }
        }
        trace
    }
}

/// Scrubs credential-shaped values and machine-local paths before a
/// record crosses the public/diagnostic boundary.
pub struct Redactor {
    sensitive_values: Vec<String>,
    home_prefixes: Vec<String>,
}

impl Redactor {
    /// A redactor over the host environment: every value stored under a
    /// name containing `key`, `token`, `secret`, `password` or
    /// `credential` is a sensitive literal to strip, and the user's
    /// home paths are machine-local.
    pub fn from_env() -> Self {
        let mut sensitive_values = Vec::new();
        let mut home_prefixes = Vec::new();
        for (key, value) in std::env::vars() {
            let lower = key.to_lowercase();
            if !value.is_empty()
                && ["key", "token", "secret", "password", "credential"]
                    .iter()
                    .any(|needle| lower.contains(needle))
            {
                sensitive_values.push(value.clone());
            }
            if (key == "HOME" || key == "USERPROFILE") && !value.is_empty() {
                home_prefixes.push(value);
            }
        }
        Redactor {
            sensitive_values,
            home_prefixes,
        }
    }

    /// Scrub `text` for the diagnostic boundary.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for value in &self.sensitive_values {
            out = out.replace(value.as_str(), "<redacted>");
        }
        for prefix in &self.home_prefixes {
            out = out.replace(prefix.as_str(), "~");
        }
        out
    }
}
