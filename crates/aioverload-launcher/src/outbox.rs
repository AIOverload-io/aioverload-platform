//! The launcher store's transactional outbox and scheduled-tick leases
//! (ADR-0039 §4, M3b): every query runs against the launcher's own pool and
//! migrations (`0012_outbox_and_ticks.sql`).

use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::command::BoxFuture;
use aioverload_events::outbox::{OutboxEvent, OutboxRow, OutboxStore};
use aioverload_events::ticks::TickStore;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::state::{RunRecord, Store};

/// Namespace for deterministic launcher lifecycle event ids (UUIDv5).
const NS_LAUNCHER_EVENT: Uuid = Uuid::from_u128(0x6f708192_a3b4_4f90_a1b2_c3d4e5f60718);

/// The deterministic `agent.v0.launched` event id of one run.
#[must_use]
pub fn launched_event_id(run_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_LAUNCHER_EVENT, format!("{run_id}/launched").as_bytes())
}

/// The deterministic `run.v0.completed` event id of one run.
#[must_use]
pub fn completed_event_id(run_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_LAUNCHER_EVENT, format!("{run_id}/completed").as_bytes())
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
            "enqueueing the launcher outbox event {} failed: {e}",
            event.id
        )
    })?;
    Ok(())
}

/// Builds the `agent.v0.launched` outbox event of a freshly spawned run.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn launched_event(run: &RunRecord) -> SharedResult<OutboxEvent> {
    let payload = aioverload_events::lifecycle::AgentLaunched {
        agent_id: run.agent_id.unwrap_or_else(Uuid::now_v7),
        env_id: run.env_id,
        harness: run.harness.clone(),
        launched_by: run.owner_id,
        metadata: crate::state::run_metadata(run),
    };
    OutboxEvent::new(
        Some(launched_event_id(run.id)),
        aioverload_events::lifecycle::AGENT_LAUNCHED.subject()?,
        crate::bootstrap::SERVICE,
        &payload,
    )
}

/// Builds the `run.v0.completed` outbox event of a terminal run.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
#[allow(clippy::too_many_arguments)]
pub fn completed_event(
    run_id: Uuid,
    session_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    status: crate::state::RunStatus,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    harness: &str,
    env_id: Option<Uuid>,
) -> SharedResult<OutboxEvent> {
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("harness".to_string(), harness.to_string());
    if let Some(env_id) = env_id {
        metadata.insert("env_id".to_string(), env_id.to_string());
    }
    if let Some(agent_id) = agent_id {
        metadata.insert("agent_id".to_string(), agent_id.to_string());
    }
    let payload = aioverload_events::lifecycle::RunCompleted {
        run_id,
        session_id,
        agent_id,
        outcome: match status {
            crate::state::RunStatus::Succeeded => {
                aioverload_events::lifecycle::RunOutcome::Succeeded
            }
            _ => aioverload_events::lifecycle::RunOutcome::Failed,
        },
        exit_code,
        duration_ms,
        metadata,
    };
    OutboxEvent::new(
        Some(completed_event_id(run_id)),
        aioverload_events::lifecycle::RUN_COMPLETED.subject()?,
        crate::bootstrap::SERVICE,
        &payload,
    )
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

impl TickStore for Store {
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
