//! The terminal log line of a workflow execution (ADR-0013, ADR-0039 §4).
//!
//! `workflows.v0.execution.started` and `workflows.v0.execution.completed`
//! commit as transactional outbox rows (`Store::insert_execution`, the
//! interpreter's journaled `emit:outcome` step, and `Ops::publish_cancelled`)
//! and are delivered at-least-once by the worker's outbox relay under
//! deterministic event ids.

use crate::contracts::OutcomeStatus;

/// The execution's terminal line: the status word and the level that word
/// deserves come from the same match, so they cannot disagree. Called once
/// the terminal outbox row is durable — inside the interpreter's journaled
/// `emit:outcome` step (so a recovered workflow replays the recorded step
/// result and never repeats it), and on the cancel that moved the execution
/// into `cancelled`.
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
