//! The lifecycle events of the workflows service (ADR-0013): versioned
//! facts on the backbone — `workflows.v0.execution.started` and
//! `workflows.v0.execution.completed` (the latter published by the
//! interpreter's last journaled step). Best effort: the engine's store is
//! the source of truth, the events its broadcast.

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use serde::Serialize;

use crate::contracts::ExecutionStarted;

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
        self.publish("execution.started", payload).await;
    }

    /// One payload on one lifecycle subject, best effort.
    async fn publish<T: Serialize>(&self, event: &str, payload: &T) {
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
        if let Err(error) = bus
            .publish(&subject, &EventEnvelope::new("workflows-service", payload))
            .await
        {
            aioverload_shared::tracing::warn!(error = %error, subject = %subject, "a lifecycle event could not be published");
        }
    }
}
