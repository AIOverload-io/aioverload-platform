//! The common event envelope.
//!
//! Every event in the platform travels in the same envelope: a fresh [`uuid`] v7 id,
//! the emitting source, optional correlation and causation ids to follow chains of
//! events, an RFC 3339 timestamp, the envelope schema version and the typed payload.
//!
//! Chaining: [`EventEnvelope::next`] derives the next event of a causal chain — the
//! parent's id becomes the causation id and the root of the chain becomes the
//! correlation id — so cross-service state changes stay traceable from their first
//! cause to their last effect.
//!
//! The wire format is the serde representation of [`EventEnvelope`]: JSON with
//! snake_case fields. Its contract is published as a JSON Schema by [`crate::schema`].

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The current schema version of the envelope itself.
///
/// `0` means `v0`: unstable, breaking changes allowed without a migration path. Once
/// another brick depends on the envelope for real work it graduates to `v1` and a
/// breaking change must be published as a new version alongside.
pub const SCHEMA_VERSION: u32 = 0;

/// The envelope every event travels in.
///
/// # Examples
///
/// ```
/// # use aioverload_events::events::EventEnvelope;
/// let created = EventEnvelope::new("sandbox-service", "payload");
/// assert_eq!(created.schema_version, aioverload_events::events::SCHEMA_VERSION);
///
/// // The next event of the causal chain inherits correlation and causation ids:
/// let ready = created.next("sandbox-service", "payload-2");
/// assert_eq!(ready.causation_id, Some(created.id));
/// assert_eq!(ready.correlation_id, Some(created.id));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(
    description = "The envelope every event travels in: id, source, correlation and causation ids, timestamp, schema version and the typed payload."
)]
pub struct EventEnvelope<T> {
    /// Unique id of this event (UUID v7, time-ordered).
    pub id: Uuid,
    /// Identity of the emitting service or principal, e.g. `sandbox-service`.
    pub source: String,
    /// Id of the root event of the chain this event belongs to, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<Uuid>,
    /// Id of the event that directly caused this one, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub causation_id: Option<Uuid>,
    /// When the event was emitted (RFC 3339, UTC).
    pub timestamp: DateTime<Utc>,
    /// Version of the envelope schema on the wire.
    pub schema_version: u32,
    /// The typed event payload.
    pub payload: T,
}

impl<T> EventEnvelope<T> {
    /// Creates a new envelope: fresh UUID v7 id, current timestamp, current
    /// [`SCHEMA_VERSION`], no correlation or causation id yet.
    #[must_use]
    pub fn new(source: impl Into<String>, payload: T) -> Self {
        EventEnvelope {
            id: Uuid::now_v7(),
            source: source.into(),
            correlation_id: None,
            causation_id: None,
            timestamp: Utc::now(),
            schema_version: SCHEMA_VERSION,
            payload,
        }
    }

    /// Sets the correlation id (the root event of the chain).
    #[must_use]
    pub fn with_correlation_id(mut self, id: Uuid) -> Self {
        self.correlation_id = Some(id);
        self
    }

    /// Sets the causation id (the event that directly caused this one).
    #[must_use]
    pub fn with_causation_id(mut self, id: Uuid) -> Self {
        self.causation_id = Some(id);
        self
    }

    /// Derives the next envelope of a causal chain from this one.
    ///
    /// The new event gets a fresh id and timestamp; its causation id is this event's
    /// id, and its correlation id is this event's correlation id when known, or this
    /// event's id when it is the root of the chain.
    #[must_use]
    pub fn next<P>(&self, source: impl Into<String>, payload: P) -> EventEnvelope<P> {
        EventEnvelope {
            id: Uuid::now_v7(),
            source: source.into(),
            correlation_id: Some(self.correlation_id.unwrap_or(self.id)),
            causation_id: Some(self.id),
            timestamp: Utc::now(),
            schema_version: SCHEMA_VERSION,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_envelope_gets_fresh_v7_id_and_current_schema_version() {
        let envelope = EventEnvelope::new("sandbox-service", 42);
        assert_eq!(envelope.id.get_version_num(), 7);
        assert_eq!(envelope.source, "sandbox-service");
        assert_eq!(envelope.correlation_id, None);
        assert_eq!(envelope.causation_id, None);
        assert_eq!(envelope.schema_version, SCHEMA_VERSION);
        assert_eq!(envelope.payload, 42);
        // emitted "now", give or take a couple of seconds of test scheduling
        let age = Utc::now().signed_duration_since(envelope.timestamp);
        assert!(age.num_seconds().abs() < 5, "timestamp is {age} old");
    }

    #[test]
    fn setters_set_correlation_and_causation() {
        let root = Uuid::now_v7();
        let cause = Uuid::now_v7();
        let envelope = EventEnvelope::new("iam-service", ())
            .with_correlation_id(root)
            .with_causation_id(cause);
        assert_eq!(envelope.correlation_id, Some(root));
        assert_eq!(envelope.causation_id, Some(cause));
    }

    #[test]
    fn next_propagates_the_chain() {
        let root = EventEnvelope::new("sandbox-service", 1);
        let middle = root.next("sandbox-service", 2);
        let leaf = middle.next("launcher-service", 3);

        assert_eq!(middle.causation_id, Some(root.id));
        assert_eq!(middle.correlation_id, Some(root.id));
        assert_eq!(leaf.causation_id, Some(middle.id));
        assert_eq!(
            leaf.correlation_id,
            Some(root.id),
            "correlation stays the chain root"
        );

        let traced = root.with_correlation_id(Uuid::now_v7());
        let after = traced.next("sandbox-service", 4);
        assert_eq!(after.correlation_id, traced.correlation_id);
    }

    #[test]
    fn json_roundtrip_preserves_every_field() {
        let envelope = EventEnvelope::new(
            "sandbox-service",
            Env {
                name: "demo".into(),
            },
        )
        .with_correlation_id(Uuid::now_v7())
        .with_causation_id(Uuid::now_v7());

        let json = serde_json::to_string(&envelope).expect("serialization cannot fail");
        let parsed: EventEnvelope<Env> =
            serde_json::from_str(&json).expect("deserialization cannot fail");
        assert_eq!(parsed, envelope);
        assert_eq!(parsed.payload.name, "demo");
    }

    #[test]
    fn correlation_and_causation_are_omitted_when_absent() {
        let json = serde_json::to_string(&EventEnvelope::new("sandbox-service", ())).unwrap();
        assert!(!json.contains("correlation_id"));
        assert!(!json.contains("causation_id"));
        assert!(json.contains("\"schema_version\""));
        assert!(json.contains("\"timestamp\""));
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Env {
        name: String,
    }
}
