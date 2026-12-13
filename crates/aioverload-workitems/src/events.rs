//! The lifecycle events of the workitems service (ADR-0025 §9, ADR-0026
//! §6, ADR-0029 §9, ADR-0039 §4): versioned facts on the backbone — the item
//! events (`workitems.v0.item.created`, `workitems.v0.item.assigned`,
//! `workitems.v0.item.status_changed`, `workitems.v0.proposal.recorded`,
//! `workitems.v0.implementation.recorded`) and the six Project events
//! (`workitems.v0.project.created`,
//! `workitems.v0.project.status_changed`,
//! `workitems.v0.project_member.added`,
//! `workitems.v0.project_member.removed`,
//! `workitems.v0.project_repository.registered`,
//! `workitems.v0.project_repository.removed`), every envelope correlated
//! by its project's or item's id.
//!
//! Every event is written to the workitems transactional outbox (`0007`)
//! in the **same** Postgres transaction as the state change (`*_in`), or
//! via `Store::enqueue` for standalone facts, and delivered at-least-once
//! to JetStream by the worker's outbox relay.

use aioverload_events::SharedResult;
use aioverload_events::outbox::{OutboxEvent, OutboxStore};
use aioverload_events::subject::{Subject, Version};
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::contracts::{
    ImplementationRecorded, ItemAssigned, ItemCreated, ItemStatusChanged, ProjectCreated,
    ProjectMemberAdded, ProjectMemberRemoved, ProjectRepositoryRegistered,
    ProjectRepositoryRemoved, ProjectStatusChanged, ProposalRecorded,
};
use crate::store::Store;

/// The lifecycle outbox writer of the workitems module.
#[derive(Clone)]
pub struct Events {
    store: Option<Store>,
}

impl Events {
    /// A writer committing into the workitems store's outbox.
    #[must_use]
    pub fn connected(store: Store) -> Self {
        Events { store: Some(store) }
    }

    /// A writer without a store (pure unit tests).
    #[must_use]
    pub fn disabled() -> Self {
        Events { store: None }
    }

    /// Emits `workitems.v0.item.created`.
    pub async fn item_created(&self, payload: &ItemCreated) {
        self.send("item.created", payload, payload.work_item_id)
            .await;
    }

    /// Emits `workitems.v0.item.created` inside `tx`.
    pub async fn item_created_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ItemCreated,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "item.created",
            payload,
            payload.work_item_id,
        )
        .await
    }

    /// Emits `workitems.v0.item.assigned`.
    pub async fn item_assigned(&self, payload: &ItemAssigned) {
        self.send("item.assigned", payload, payload.work_item_id)
            .await;
    }

    /// Emits `workitems.v0.item.assigned` inside `tx`.
    pub async fn item_assigned_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ItemAssigned,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "item.assigned",
            payload,
            payload.work_item_id,
        )
        .await
    }

    /// Emits `workitems.v0.item.status_changed`.
    pub async fn item_status_changed(&self, payload: &ItemStatusChanged) {
        self.send("item.status_changed", payload, payload.work_item_id)
            .await;
    }

    /// Emits `workitems.v0.item.status_changed` inside `tx`.
    pub async fn item_status_changed_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ItemStatusChanged,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "item.status_changed",
            payload,
            payload.work_item_id,
        )
        .await
    }

    /// Emits `workitems.v0.proposal.recorded`.
    pub async fn proposal_recorded(&self, payload: &ProposalRecorded) {
        self.send("proposal.recorded", payload, payload.work_item_id)
            .await;
    }

    /// Emits `workitems.v0.proposal.recorded` inside `tx`.
    pub async fn proposal_recorded_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProposalRecorded,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "proposal.recorded",
            payload,
            payload.work_item_id,
        )
        .await
    }

    /// Emits `workitems.v0.implementation.recorded`.
    pub async fn implementation_recorded(&self, payload: &ImplementationRecorded) {
        self.send("implementation.recorded", payload, payload.work_item_id)
            .await;
    }

    /// Emits `workitems.v0.implementation.recorded` inside `tx`.
    pub async fn implementation_recorded_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ImplementationRecorded,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "implementation.recorded",
            payload,
            payload.work_item_id,
        )
        .await
    }

    /// Emits `workitems.v0.project.created` (ADR-0029 §9).
    pub async fn project_created(&self, payload: &ProjectCreated) {
        self.send("project.created", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project.created` inside `tx`.
    pub async fn project_created_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectCreated,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project.created",
            payload,
            payload.project_id,
        )
        .await
    }

    /// Emits `workitems.v0.project.status_changed` (ADR-0029 §9).
    pub async fn project_status_changed(&self, payload: &ProjectStatusChanged) {
        self.send("project.status_changed", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project.status_changed` inside `tx`.
    pub async fn project_status_changed_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectStatusChanged,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project.status_changed",
            payload,
            payload.project_id,
        )
        .await
    }

    /// Emits `workitems.v0.project_member.added` (ADR-0029 §9).
    pub async fn project_member_added(&self, payload: &ProjectMemberAdded) {
        self.send("project_member.added", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project_member.added` inside `tx`.
    pub async fn project_member_added_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectMemberAdded,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project_member.added",
            payload,
            payload.project_id,
        )
        .await
    }

    /// Emits `workitems.v0.project_member.removed` (ADR-0029 §9).
    pub async fn project_member_removed(&self, payload: &ProjectMemberRemoved) {
        self.send("project_member.removed", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project_member.removed` inside `tx`.
    pub async fn project_member_removed_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectMemberRemoved,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project_member.removed",
            payload,
            payload.project_id,
        )
        .await
    }

    /// Emits `workitems.v0.project_repository.registered` (ADR-0029 §9).
    pub async fn project_repository_registered(&self, payload: &ProjectRepositoryRegistered) {
        self.send("project_repository.registered", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project_repository.registered` inside `tx`.
    pub async fn project_repository_registered_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectRepositoryRegistered,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project_repository.registered",
            payload,
            payload.project_id,
        )
        .await
    }

    /// Emits `workitems.v0.project_repository.removed` (ADR-0029 §9).
    pub async fn project_repository_removed(&self, payload: &ProjectRepositoryRemoved) {
        self.send("project_repository.removed", payload, payload.project_id)
            .await;
    }

    /// Emits `workitems.v0.project_repository.removed` inside `tx`.
    pub async fn project_repository_removed_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        payload: &ProjectRepositoryRemoved,
    ) -> SharedResult<()> {
        send_in(
            tx,
            self.store.as_ref(),
            "project_repository.removed",
            payload,
            payload.project_id,
        )
        .await
    }

    async fn send<T: Serialize>(&self, event: &str, payload: &T, correlation: Uuid) {
        let Some(store) = &self.store else {
            return;
        };
        match build(event, payload, correlation) {
            Ok(outbox) => {
                if let Err(error) = store.enqueue(outbox).await {
                    aioverload_shared::tracing::warn!(error = %error, event, "a workitems outbox event could not be recorded");
                }
            }
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, event, "a workitems lifecycle event could not be built");
            }
        }
    }
}

fn build<T: Serialize>(event: &str, payload: &T, correlation: Uuid) -> SharedResult<OutboxEvent> {
    let subject = Subject::new("workitems", Version::V0, event)?;
    let mut outbox = OutboxEvent::new(None, subject, crate::SERVICE, payload)?;
    outbox.envelope.correlation_id = Some(correlation);
    Ok(outbox)
}

async fn send_in<T: Serialize>(
    tx: &mut Transaction<'_, Postgres>,
    store: Option<&Store>,
    event: &str,
    payload: &T,
    correlation: Uuid,
) -> SharedResult<()> {
    if store.is_some() {
        crate::outbox::enqueue_in(tx, &build(event, payload, correlation)?).await?;
    }
    Ok(())
}
