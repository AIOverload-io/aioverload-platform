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

use crate::contracts::{ExecutionCompleted, ExecutionStarted, OutcomeStatus};

/// The execution's terminal line: the status word and the level that word
/// deserves come from the same match, so they cannot disagree. Called from the
/// two places that publish `workflows.v0.execution.completed` — the
/// interpreter's last journaled step and the cancel handler — and the
/// guarantee it keeps is one line per *terminal fact*: the interpreter logs
/// after its publish succeeded and only on the attempt that landed (a journaled
/// replay re-reads the recorded result, a failed publish logs nothing), and the
/// cancel handler logs only when its cancel moved the execution, so a retried
/// or re-driven cancel re-publishes the same envelope with no second line.
///
/// `duration_ms` is deliberately absent: the row already carries its start
/// time (`created_at`), but the query the publish path reads does not return
/// it, so adding it is one more selected column plus a `.sqlx` cache refresh —
/// not a new query.
pub(crate) fn log_terminal(execution_id: &str, status: OutcomeStatus) {
    match status {
        OutcomeStatus::Completed => {
            aioverload_shared::tracing::info!(%execution_id, status = "completed", "the execution completed")
        }
        OutcomeStatus::Failed => {
            aioverload_shared::tracing::error!(%execution_id, status = "failed", "the execution failed")
        }
        OutcomeStatus::Rejected => {
            aioverload_shared::tracing::warn!(%execution_id, status = "rejected", "the execution was rejected")
        }
        OutcomeStatus::TimedOut => {
            aioverload_shared::tracing::warn!(%execution_id, status = "timed_out", "the execution timed out")
        }
        OutcomeStatus::Cancelled => {
            aioverload_shared::tracing::warn!(%execution_id, status = "cancelled", "the execution was cancelled")
        }
    }
}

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
