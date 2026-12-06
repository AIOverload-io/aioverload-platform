//! The lifecycle events of the workitems service (ADR-0025 §9, ADR-0026
//! §6): versioned facts on the backbone — `workitems.v0.item.created`,
//! `workitems.v0.item.assigned`, `workitems.v0.item.status_changed`,
//! `workitems.v0.proposal.recorded` and
//! `workitems.v0.implementation.recorded`. Best effort: the workitems DB is
//! the truth, the events its broadcast — never authoritative.

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use serde::Serialize;

use crate::contracts::{
    ImplementationRecorded, ItemAssigned, ItemCreated, ItemStatusChanged, ProposalRecorded,
};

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

    /// Publishes `workitems.v0.item.created`.
    pub async fn item_created(&self, payload: &ItemCreated) {
        self.publish("item.created", payload, payload.work_item_id)
            .await;
    }

    /// Publishes `workitems.v0.item.assigned`.
    pub async fn item_assigned(&self, payload: &ItemAssigned) {
        self.publish("item.assigned", payload, payload.work_item_id)
            .await;
    }

    /// Publishes `workitems.v0.item.status_changed`.
    pub async fn item_status_changed(&self, payload: &ItemStatusChanged) {
        self.publish("item.status_changed", payload, payload.work_item_id)
            .await;
    }

    /// Publishes `workitems.v0.proposal.recorded`.
    pub async fn proposal_recorded(&self, payload: &ProposalRecorded) {
        self.publish("proposal.recorded", payload, payload.work_item_id)
            .await;
    }

    /// Publishes `workitems.v0.implementation.recorded`.
    pub async fn implementation_recorded(&self, payload: &ImplementationRecorded) {
        self.publish("implementation.recorded", payload, payload.work_item_id)
            .await;
    }

    /// One payload on one lifecycle subject, best effort, correlated by the
    /// item id.
    async fn publish<T: Serialize>(&self, event: &str, payload: &T, correlation: uuid::Uuid) {
        let Some(bus) = &self.bus else {
            return;
        };
        let subject = match Subject::new("workitems", Version::V0, event) {
            Ok(subject) => subject,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the lifecycle subject is invalid");
                return;
            }
        };
        let mut envelope = EventEnvelope::new("workitems-service", payload);
        envelope.correlation_id = Some(correlation);
        if let Err(error) = bus.publish(&subject, &envelope).await {
            aioverload_shared::tracing::warn!(error = %error, subject = %subject, "a lifecycle event could not be published");
        }
    }
}
