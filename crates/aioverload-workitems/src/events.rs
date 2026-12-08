//! The lifecycle events of the workitems service (ADR-0025 §9, ADR-0026
//! §6, ADR-0029 §9): versioned facts on the backbone — the item events
//! (`workitems.v0.item.created`, `workitems.v0.item.assigned`,
//! `workitems.v0.item.status_changed`, `workitems.v0.proposal.recorded`,
//! `workitems.v0.implementation.recorded`) and the six Project events
//! (`workitems.v0.project.created`,
//! `workitems.v0.project.status_changed`,
//! `workitems.v0.project_member.added`,
//! `workitems.v0.project_member.removed`,
//! `workitems.v0.project_repository.registered`,
//! `workitems.v0.project_repository.removed`), every envelope correlated
//! by its project's id. Best effort: the workitems DB is the truth, the
//! events its broadcast — never authoritative.

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use serde::Serialize;

use crate::contracts::{
    ImplementationRecorded, ItemAssigned, ItemCreated, ItemStatusChanged, ProjectCreated,
    ProjectMemberAdded, ProjectMemberRemoved, ProjectRepositoryRegistered,
    ProjectRepositoryRemoved, ProjectStatusChanged, ProposalRecorded,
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

    /// Publishes `workitems.v0.project.created` (ADR-0029 §9).
    pub async fn project_created(&self, payload: &ProjectCreated) {
        self.publish("project.created", payload, payload.project_id)
            .await;
    }

    /// Publishes `workitems.v0.project.status_changed` (ADR-0029 §9) —
    /// the archive/restore facts.
    pub async fn project_status_changed(&self, payload: &ProjectStatusChanged) {
        self.publish("project.status_changed", payload, payload.project_id)
            .await;
    }

    /// Publishes `workitems.v0.project_member.added` (ADR-0029 §9).
    pub async fn project_member_added(&self, payload: &ProjectMemberAdded) {
        self.publish("project_member.added", payload, payload.project_id)
            .await;
    }

    /// Publishes `workitems.v0.project_member.removed` (ADR-0029 §9).
    pub async fn project_member_removed(&self, payload: &ProjectMemberRemoved) {
        self.publish("project_member.removed", payload, payload.project_id)
            .await;
    }

    /// Publishes `workitems.v0.project_repository.registered`
    /// (ADR-0029 §9).
    pub async fn project_repository_registered(&self, payload: &ProjectRepositoryRegistered) {
        self.publish("project_repository.registered", payload, payload.project_id)
            .await;
    }

    /// Publishes `workitems.v0.project_repository.removed` (ADR-0029 §9).
    pub async fn project_repository_removed(&self, payload: &ProjectRepositoryRemoved) {
        self.publish("project_repository.removed", payload, payload.project_id)
            .await;
    }

    /// One payload on one lifecycle subject, best effort, correlated by
    /// the project or the item id.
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
