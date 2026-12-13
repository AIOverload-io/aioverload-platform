//! The audit trail: every decision and issuance, published as events.
//!
//! Every allow, deny, delegation and revocation in the platform becomes an
//! [`AuditEvent`] and travels on the platform event bus, on the versioned
//! subjects `iam.v0.audit.allow`, `iam.v0.audit.deny`,
//! `iam.v0.audit.delegated` and `iam.v0.audit.revoked`, inside the common
//! envelope of [`aioverload_events`]. Issuances — token exchange, API keys,
//! NATS credentials — audit as the decision that permitted them.
//!
//! The [`AuditSink`] trait decides where events go: the bus publisher
//! ([`AuditPublisher`]) here, and whatever durable store the host adds — the
//! IAM server persists every event in Postgres *and* publishes it, so the
//! trail survives a bus outage while other services' events, subscribed off
//! the bus, land in the same queryable store.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use aioverload_events::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::outbox::{OutboxEvent, OutboxStore};
use aioverload_events::subject::{Subject, Version};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SharedResult;

/// A boxed future, the async-trait pattern without the dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The kind of an audit event; each kind has its own subject segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// A guard decision allowed a request.
    Allow,
    /// A guard decision denied a request (or a request failed authentication).
    Deny,
    /// A delegation was minted: an agent acting on behalf of a principal with
    /// a strictly smaller scope subset.
    Delegated,
    /// Authority was revoked: roles pulled from a principal, a key or a
    /// delegation disabled, or a principal disabled mid-life.
    Revoked,
}

impl AuditKind {
    /// The event part of the audit subject, e.g. `audit.allow`.
    #[must_use]
    pub fn event_segment(self) -> &'static str {
        match self {
            AuditKind::Allow => "audit.allow",
            AuditKind::Deny => "audit.deny",
            AuditKind::Delegated => "audit.delegated",
            AuditKind::Revoked => "audit.revoked",
        }
    }
    /// The full audit subject of the kind: `iam.v0.audit.<kind>`.
    ///
    /// # Errors
    ///
    /// Returns an error only if this crate's registry literals were invalid —
    /// a bug caught by this module's tests.
    pub fn subject(self) -> SharedResult<Subject> {
        Subject::new("iam", Version::V0, self.event_segment())
    }
}

impl std::fmt::Display for AuditKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditKind::Allow => f.write_str("allow"),
            AuditKind::Deny => f.write_str("deny"),
            AuditKind::Delegated => f.write_str("delegated"),
            AuditKind::Revoked => f.write_str("revoked"),
        }
    }
}

/// One audited decision or issuance, as published and persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// The kind: allow, deny, delegated or revoked.
    pub kind: AuditKind,
    /// Unique id of this audit record (UUID v7, time-ordered).
    pub decision_id: Uuid,
    /// When the decision happened (RFC 3339, UTC).
    pub occurred_at: DateTime<Utc>,
    /// The principal the decision is about, when one was known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<Uuid>,
    /// The action that was requested, e.g. `iam.principal.list`.
    pub action: String,
    /// The resource the action targeted, as `Type::id`.
    pub resource: String,
    /// Why the decision fell the way it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The emitting service.
    pub source: String,
    /// The "with whom": the on-behalf-of actor, the origin, method and path.
    #[serde(default)]
    pub context: BTreeMap<String, String>,
}

impl AuditEvent {
    /// A fresh event of the given kind, stamped now with a fresh decision id.
    #[must_use]
    pub fn new(kind: AuditKind, source: impl Into<String>) -> Self {
        AuditEvent {
            kind,
            decision_id: Uuid::now_v7(),
            occurred_at: Utc::now(),
            principal_id: None,
            action: String::new(),
            resource: String::new(),
            reason: None,
            source: source.into(),
            context: BTreeMap::new(),
        }
    }

    /// Sets the principal the decision is about.
    #[must_use]
    pub fn for_principal(mut self, principal_id: Uuid) -> Self {
        self.principal_id = Some(principal_id);
        self
    }

    /// Sets the requested action.
    #[must_use]
    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = action.into();
        self
    }

    /// Sets the targeted resource, as `Type::id`.
    #[must_use]
    pub fn with_resource(mut self, resource: impl std::fmt::Display) -> Self {
        self.resource = resource.to_string();
        self
    }

    /// Sets the reason.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Adds one context entry (actor, origin, method, path, ...).
    #[must_use]
    pub fn with_context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.context.insert(key.into(), value.into());
        self
    }
}

/// Where audit events go. Implemented by the bus publisher here and by the
/// host's durable sink; the guard calls it for every decision.
pub trait AuditSink: Send + Sync {
    /// Records one audit event.
    ///
    /// # Errors
    ///
    /// Returns an error when the event cannot be recorded; the guard treats
    /// that as a failure to audit, which fails closed.
    fn audit<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>>;
}

/// Publishes audit events on the bus, on `iam.v0.audit.*`.
#[derive(Clone)]
pub struct AuditPublisher {
    bus: EventBus,
    source: String,
}

impl AuditPublisher {
    /// Wraps a connected bus; `source` names the emitting service in every
    /// envelope.
    #[must_use]
    pub fn new(bus: EventBus, source: impl Into<String>) -> Self {
        AuditPublisher {
            bus,
            source: source.into(),
        }
    }

    /// The wrapped bus, for hosts wiring subscribers alongside publishing.
    #[must_use]
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// The emitting service name stamped as the envelope source.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Publishes one audit event in the common envelope on its kind's subject.
    ///
    /// # Errors
    ///
    /// Returns an error when serialization or the publish fails (e.g. a
    /// scoped credential that may not publish on `iam.v0.audit.*`).
    pub async fn publish(&self, event: &AuditEvent) -> SharedResult<()> {
        let subject = event.kind.subject()?;
        let envelope = EventEnvelope::new(self.source.clone(), event);
        self.bus.publish(&subject, &envelope).await
    }
}

impl AuditSink for AuditPublisher {
    fn audit<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { self.publish(event).await })
    }
}

/// An [`AuditSink`] committing every guard audit fact into the owning
/// domain's own transactional outbox (ADR-0039 §4): the guard still fails
/// closed when the insert fails, while the domain's `worker` relay delivers
/// the event to JetStream at-least-once under the deterministic
/// [`AuditEvent::decision_id`].
#[derive(Clone)]
pub struct OutboxAuditSink<S> {
    store: S,
    source: String,
}

impl<S: OutboxStore> OutboxAuditSink<S> {
    /// Wraps the domain's outbox store; `source` names the emitting service.
    #[must_use]
    pub fn new(store: S, source: impl Into<String>) -> Self {
        Self {
            store,
            source: source.into(),
        }
    }
}

impl<S: OutboxStore> AuditSink for OutboxAuditSink<S> {
    fn audit<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let outbox = OutboxEvent::new(
                Some(event.decision_id),
                event.kind.subject()?,
                self.source.clone(),
                event,
            )?;
            self.store.enqueue(outbox).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_the_canonical_subjects() -> SharedResult<()> {
        assert_eq!(
            AuditKind::Allow.subject()?.to_string(),
            "iam.v0.audit.allow"
        );
        assert_eq!(AuditKind::Deny.subject()?.to_string(), "iam.v0.audit.deny");
        assert_eq!(
            AuditKind::Delegated.subject()?.to_string(),
            "iam.v0.audit.delegated"
        );
        assert_eq!(
            AuditKind::Revoked.subject()?.to_string(),
            "iam.v0.audit.revoked"
        );
        Ok(())
    }

    #[test]
    fn events_serialize_with_snake_case_kinds() -> SharedResult<()> {
        let event = AuditEvent::new(AuditKind::Delegated, "iam-service")
            .for_principal(Uuid::now_v7())
            .with_action("iam.delegation.create")
            .with_resource("Delegation::abc")
            .with_reason("strictly smaller subset granted")
            .with_context("actor_id", "user-1");
        let json = serde_json::to_value(&event)?;
        assert_eq!(json["kind"], "delegated");
        assert_eq!(json["action"], "iam.delegation.create");
        assert_eq!(json["context"]["actor_id"], "user-1");
        // roundtrip
        let parsed: AuditEvent = serde_json::from_value(json)?;
        assert_eq!(parsed, event);
        Ok(())
    }

    #[test]
    fn optional_fields_are_omitted_not_nulled() -> SharedResult<()> {
        let event = AuditEvent::new(AuditKind::Deny, "iam-service");
        let json = serde_json::to_string(&event)?;
        assert!(!json.contains("principal_id"));
        assert!(!json.contains("reason"));
        assert!(json.contains("\"source\":\"iam-service\""));
        Ok(())
    }
}
