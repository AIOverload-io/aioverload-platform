//! The aioverload-connectors store's transactional outbox and scheduled-tick leases (ADR-0039 §4, M3b):
//! every query runs against the domain's own pool and migrations.

use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::command::BoxFuture;
use aioverload_events::outbox::{OutboxEvent, OutboxRow, OutboxStore};
use aioverload_events::ticks::TickStore;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::store::ConnectorStore;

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
            "enqueueing the connector outbox event {} failed: {e}",
            event.id
        )
    })?;
    Ok(())
}

impl OutboxStore for ConnectorStore {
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

impl TickStore for ConnectorStore {
    fn claim_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
        lease: Duration,
    ) -> BoxFuture<'a, SharedResult<bool>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "queries/tick_claim.sql",
                job,
                tick_id,
                owner,
                lease.as_millis() as i64,
            )
            .fetch_optional(self.pool())
            .await?;
            Ok(row.is_some())
        })
    }

    fn complete_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
    ) -> BoxFuture<'a, SharedResult<bool>> {
        Box::pin(async move {
            let row = sqlx::query_file!("queries/tick_complete.sql", job, tick_id, owner)
                .fetch_optional(self.pool())
                .await?;
            Ok(row.is_some())
        })
    }

    fn release_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            sqlx::query_file!("queries/tick_release.sql", job, tick_id, owner)
                .fetch_optional(self.pool())
                .await?;
            Ok(())
        })
    }
}
