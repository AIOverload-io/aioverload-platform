//! The aioverload-workflows store's transactional outbox (ADR-0039 §4, M3b):
//! every query runs against the domain's own pool and migrations.

use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::command::BoxFuture;
use aioverload_events::outbox::{OutboxEvent, OutboxRow, OutboxStore};

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::contracts::{ExecutionCompleted, ExecutionStarted};
use crate::store::{ExecutionInsert, Store};

/// Namespace for deterministic workflow start event ids (UUIDv5).
const NS_STARTED_EVENT: Uuid = Uuid::from_u128(0x8192a3b4_c5d6_41b2_93c4_e5f60718293a);

/// The deterministic `workflows.v0.execution.started` event id of one execution.
#[must_use]
pub fn started_event_id(execution_id: &str) -> Uuid {
    Uuid::new_v5(&NS_STARTED_EVENT, execution_id.as_bytes())
}

/// Builds the `workflows.v0.execution.started` outbox event of a claimed
/// execution.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn started_event(insert: &ExecutionInsert) -> SharedResult<OutboxEvent> {
    let payload = ExecutionStarted {
        execution_id: insert.execution_id.clone(),
        name: insert.definition_name.clone(),
        version: insert.definition_version,
        owner_id: insert.owner_id,
        job_id: insert.job_id,
        correlation_id: insert.correlation_id,
        causation_id: insert.causation_id,
    };
    let mut event = OutboxEvent::new(
        Some(started_event_id(&insert.execution_id)),
        aioverload_events::subject::Subject::new(
            "workflows",
            aioverload_events::subject::Version::V0,
            "execution.started",
        )?,
        crate::SERVICE,
        &payload,
    )?;
    event.envelope.correlation_id = Some(insert.correlation_id);
    event.envelope.causation_id = Some(insert.causation_id);
    Ok(event)
}

/// Builds the `workflows.v0.execution.completed` outbox event under a
/// deterministic terminal event id (`completion_event_id` or `cancel_event_id`).
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn completed_event(id: Uuid, payload: &ExecutionCompleted) -> SharedResult<OutboxEvent> {
    let mut event = OutboxEvent::new(
        Some(id),
        aioverload_events::subject::Subject::new(
            "workflows",
            aioverload_events::subject::Version::V0,
            "execution.completed",
        )?,
        crate::SERVICE,
        payload,
    )?;
    event.envelope.correlation_id = Some(payload.correlation_id);
    event.envelope.causation_id = Some(payload.causation_id);
    Ok(event)
}

/// Inserts one outbox event inside the caller's state-change transaction.
///
/// # Errors
///
/// Returns an error when serialization or the insert fails.
pub async fn enqueue_in(
    tx: &mut Transaction<'_, Postgres>,
    event: &OutboxEvent,
) -> SharedResult<()> {
    let envelope = event.envelope_json()?;
    sqlx::query_file!(
        "queries/outbox_insert.sql",
        event.id,
        event.subject.to_string(),
        envelope,
        event.created_at,
    )
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        format!(
            "enqueueing the workflows outbox event {} failed: {e}",
            event.id
        )
    })?;
    Ok(())
}

impl OutboxStore for Store {
    fn enqueue<'a>(&'a self, event: OutboxEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await?;
            enqueue_in(&mut tx, &event).await?;
            tx.commit().await?;
            Ok(())
        })
    }

    fn claim_outbox<'a>(
        &'a self,
        owner: &'a str,
        claim_id: Uuid,
        limit: i64,
        lease: Duration,
    ) -> BoxFuture<'a, SharedResult<Vec<OutboxRow>>> {
        Box::pin(async move {
            let rows = sqlx::query_file!(
                "queries/outbox_claim.sql",
                limit,
                owner,
                claim_id,
                lease.as_millis() as i64,
            )
            .fetch_all(self.pool())
            .await?;
            Ok(rows
                .into_iter()
                .map(|row| OutboxRow {
                    id: row.id,
                    subject: row.subject,
                    envelope: row.envelope,
                    claim_id: row.claim_id.unwrap_or(claim_id),
                })
                .collect())
        })
    }

    fn mark_outbox_published<'a>(
        &'a self,
        id: Uuid,
        claim_id: Uuid,
    ) -> BoxFuture<'a, SharedResult<bool>> {
        Box::pin(async move {
            let row = sqlx::query_file!("queries/outbox_mark_published.sql", id, claim_id)
                .fetch_optional(self.pool())
                .await?;
            Ok(row.is_some())
        })
    }

    fn release_outbox<'a>(
        &'a self,
        id: Uuid,
        claim_id: Uuid,
        retry_after: Duration,
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            sqlx::query_file!(
                "queries/outbox_release.sql",
                id,
                claim_id,
                retry_after.as_millis() as i64,
            )
            .fetch_optional(self.pool())
            .await?;
            Ok(())
        })
    }
}
