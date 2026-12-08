//! The lifecycle events of the workflows service (ADR-0013): versioned
//! facts on the backbone — `workflows.v0.execution.started` and
//! `workflows.v0.execution.completed` (the latter published by the
//! interpreter's last journaled step, and by the cancel handler for an
//! engine-cancelled execution, F6). Best effort: the engine's store is
//! the source of truth, the events its broadcast.

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use serde::Serialize;
use uuid::Uuid;

use crate::contracts::{ExecutionCompleted, ExecutionStarted};

/// The lifecycle publisher.
#[derive(Clone)]
pub struct Events {
    bus: Option<EventBus>,
}

impl Events {
    /// A publisher connected to the backbone.
    #[must_use]
    pub fn connected(bus: EventBus) -> Self {
        Events { bus: Some(bus) }
    }

    /// A publisher without a backbone (unit tests).
    #[must_use]
    pub fn disabled() -> Self {
        Events { bus: None }
    }

    /// Publishes `workflows.v0.execution.started`.
    pub async fn started(&self, payload: &ExecutionStarted) {
        self.publish("execution.started", None, payload).await;
    }

    /// Publishes `workflows.v0.execution.completed` with
    /// `status = cancelled` — the cancel path's terminal fact (F6), under
    /// the deterministic `cancel_event_id`: a re-driven cancel re-publishes
    /// the SAME envelope, which subscribers deduplicate by id.
    pub async fn cancelled(&self, payload: &ExecutionCompleted) {
        self.publish(
            "execution.completed",
            Some(crate::ids::cancel_event_id(&payload.execution_id)),
            payload,
        )
        .await;
    }

    /// One payload on one lifecycle subject, best effort. The envelope id
    /// is fresh (UUID v7) unless the caller passes the deterministic
    /// derivation.
    async fn publish<T: Serialize>(&self, event: &str, id: Option<Uuid>, payload: &T) {
        let Some(bus) = &self.bus else {
            return;
        };
        let subject = match Subject::new("workflows", Version::V0, event) {
            Ok(subject) => subject,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the lifecycle subject is invalid");
                return;
            }
        };
        let mut envelope = EventEnvelope::new("workflows-service", payload);
        if let Some(id) = id {
            envelope.id = id;
        }
        if let Err(error) = bus.publish(&subject, &envelope).await {
            aioverload_shared::tracing::warn!(error = %error, subject = %subject, "a lifecycle event could not be published");
        }
    }
}
