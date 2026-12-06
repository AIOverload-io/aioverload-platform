//! The reconciler (ADR-0025 §5, extended by ADR-0026 §1/§7): a bounded
//! sweep over the `in_progress`, `implementing` and `cancelled` items that
//! heals every direction —
//!
//! - `in_progress`: a missing analysis start is re-driven with the *same*
//!   envelope (the workflows journal dedups it), and a terminal execution
//!   is read back through the authoritative `GET /v0/executions/{id}`,
//!   mapping `Failed`/`TimedOut`/`Cancelled` to `ready` + an error
//!   activity row. `Completed` implies the proposal already landed through
//!   the action effect, so no other mapping exists.
//! - `implementing`: the same tri-state read on the implementation
//!   execution — `error`/`cancelled` map to `in_review` + an error
//!   activity row (the approved proposal still stands); `NotFound`
//!   re-drives the recorded start with the attempt row's persisted input
//!   (the same JSON value, re-read from its JSONB column — never a
//!   reconstruction from the mutable item row); `Unreachable` waits; a
//!   `cancelled` Story is never resurrected — the transition guard makes
//!   the mapping a no-op.
//! - `cancelled`: a non-terminal execution is (re-)cancelled per ADR-0026
//!   §7's envelope discipline (the deterministic envelope for first
//!   attempts and transport retries, a fresh envelope after an
//!   executed-but-Err'd cancel — the chain's ONE `cancel_failed` row marks
//!   it, later Errs only trace) until every recorded execution reads
//!   authoritatively terminal or its cancel answers Ok; the chain then
//!   settles (`cancel_settled_at`, first-writer-wins, one `cancel_settled`
//!   row) and leaves the sweep for good. A start is never re-driven; a
//!   transport-unknown or Err'd drive never settles.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::ids;
use crate::ops::{CancelProgress, Ops};
use crate::start::StartClient;

/// A small read client for the workflows execution face
/// (`GET /v0/executions/{id}`), authenticated with the service token — an
/// ordinary API token, never a command proof.
pub struct ExecutionReader {
    /// The workflows HTTP base URL.
    base: String,
    /// The service's own bearer token.
    token: String,
    /// The HTTP client.
    http: reqwest::Client,
}

impl ExecutionReader {
    /// Builds the reader.
    #[must_use]
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Self {
        ExecutionReader {
            base: base.into(),
            token: token.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Reads the execution's effective status as a tri-state: `Found` with
    /// the status, `NotFound` when workflows answers 404 (the execution does
    /// not exist), `Unreachable` when workflows cannot answer (a transport
    /// error or a non-404 failure) — the sweep must wait rather than
    /// mistake an outage for a missing execution.
    ///
    /// The effective status accounts for the business outcome: the engine's
    /// own status is `success` whenever the interpreter ran to its end —
    /// including a business-FAILED execution, whose failure only the
    /// recorded outcome carries (`outcome.status`). A `success` engine
    /// status with a `failed`/`timed_out`/`rejected` outcome is therefore
    /// surfaced as `error`/`timed_out` — never as a success the sweep would
    /// leave alone.
    pub async fn status(&self, execution_id: Uuid) -> ExecutionRead {
        let response = self
            .http
            .get(format!("{}/v0/executions/{execution_id}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(error = %error, %execution_id, "the execution read failed; the sweep carries on");
                return ExecutionRead::Unreachable;
            }
        };
        // The service owns every execution it started, so a 403 (the guard
        // fail-closes on an owner it cannot resolve) means the execution does
        // not exist — workflows never reaches its 404 for a non-org-admin
        // caller. A re-drive on a false positive is harmless: the start
        // envelope is deterministic and the workflows journal dedups it.
        if response.status() == reqwest::StatusCode::NOT_FOUND
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return ExecutionRead::NotFound;
        }
        if !response.status().is_success() {
            return ExecutionRead::Unreachable;
        }
        let body: Value = match response.json().await {
            Ok(body) => body,
            Err(_) => return ExecutionRead::Unreachable,
        };
        let Some(engine_status) = body["status"].as_str() else {
            return ExecutionRead::Unreachable;
        };
        if engine_status != "success" {
            return ExecutionRead::Found(engine_status.to_string());
        }
        // the engine completed: the business outcome decides — a failed,
        // timed-out or rejected outcome is a terminal failure, never a
        // success the sweep would leave alone
        match body["outcome"]["status"].as_str() {
            Some("completed") => ExecutionRead::Found("success".to_string()),
            Some("timed_out") => ExecutionRead::Found("timed_out".to_string()),
            Some("failed") | Some("rejected") => ExecutionRead::Found("error".to_string()),
            // a success engine status with an unreadable outcome is not
            // proof of anything: wait for the next sweep
            _ => ExecutionRead::Unreachable,
        }
    }
}

/// The authoritative execution read's tri-state (see
/// [`ExecutionReader::status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionRead {
    /// The execution exists, with its engine status.
    Found(String),
    /// The execution is unknown to workflows (404).
    NotFound,
    /// Workflows could not answer; the sweep waits for the next one.
    Unreachable,
}

/// The reconciler: one bounded sweep over the in_progress, implementing
/// and cancelled items.
pub struct Reconciler {
    /// The operations.
    ops: Arc<Ops>,
    /// The workflows start client (the missing-start re-drive).
    start: StartClient,
    /// The workflows execution reader (the authoritative terminal read).
    executions: ExecutionReader,
    /// The story-refinement workflow binding.
    story_workflow: (String, u32),
    /// The story-implementation workflow binding.
    implementation_workflow: (String, u32),
}

impl Reconciler {
    /// Assembles the reconciler.
    #[must_use]
    pub fn new(
        ops: Arc<Ops>,
        start: StartClient,
        executions: ExecutionReader,
        story_workflow: (String, u32),
        implementation_workflow: (String, u32),
    ) -> Self {
        Reconciler {
            ops,
            start,
            executions,
            story_workflow,
            implementation_workflow,
        }
    }

    /// Runs one sweep over the in_progress, implementing and cancelled
    /// items.
    ///
    /// # Errors
    ///
    /// Returns the first store failure; per-item failures are logged and the
    /// sweep carries on.
    pub async fn sweep(&self) -> SharedResult<()> {
        let items = self.ops.store.in_progress_items().await?;
        for (id, seq, job_id, execution_id) in items {
            if let Err(error) = self.reconcile_one(id, seq, job_id, execution_id).await {
                tracing::warn!(error = %error, %id, "the reconciliation of one item failed; the sweep carries on");
            }
        }
        let items = self.ops.store.implementing_items().await?;
        for (id, seq, job_id, execution_id) in items {
            if let Err(error) = self
                .reconcile_implementation(id, seq, job_id, execution_id)
                .await
            {
                tracing::warn!(error = %error, %id, "the implementation reconciliation of one item failed; the sweep carries on");
            }
        }
        let items = self.ops.store.cancelled_items().await?;
        for (id, analysis_execution_id, implementation_execution_id) in items {
            let executions: Vec<Uuid> = [analysis_execution_id, implementation_execution_id]
                .into_iter()
                .flatten()
                .collect();
            if let Err(error) = self.reconcile_cancelled(id, executions).await {
                tracing::warn!(error = %error, %id, "the cancel reconciliation of one item failed; the sweep carries on");
            }
        }
        Ok(())
    }

    /// Reconciles one in_progress item (the analysis track, ADR-0025 §5).
    async fn reconcile_one(
        &self,
        id: Uuid,
        _seq: i32,
        job_id: Option<Uuid>,
        execution_id: Option<Uuid>,
    ) -> SharedResult<()> {
        let Some(execution_id) = execution_id else {
            // execution_id IS NULL: a manual ready → in_progress transition
            // with no assignment behind it. Never fabricate ids, never start
            // a workflow — the item is exactly where its owner put it.
            return Ok(());
        };
        match self.executions.status(execution_id).await {
            ExecutionRead::Found(status) if status == "error" => {
                self.ops
                    .reconcile_terminal(id, "Failed")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(status) if status == "timed_out" => {
                self.ops
                    .reconcile_terminal(id, "TimedOut")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(status) if status == "cancelled" => {
                self.ops
                    .reconcile_terminal(id, "Cancelled")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(_) => {
                // success (the proposal landed through the action effect) or
                // still running: nothing to heal
            }
            ExecutionRead::NotFound => {
                // the item transaction committed with these ids but the start
                // never landed (a crash between the commit and the publish):
                // re-drive with the RECORDED ids and the SAME envelope — the
                // workflows journal dedups a start that did land after all
                let Some(job_id) = job_id else {
                    // an in_progress item carrying an execution id but no job
                    // id is inconsistent; never fabricate one — skip
                    return Ok(());
                };
                let item = self.ops.get_item(id).await.map_err(|e| e.to_string())?;
                self.start
                    .start_workflow(
                        self.story_workflow.clone(),
                        execution_id,
                        job_id,
                        ids::correlation_id(id),
                        serde_json::json!({
                            "work_item_id": id,
                            "title": item.title,
                            "description": item.description,
                            "acceptance_criteria": item.acceptance_criteria,
                        }),
                    )
                    .await?;
            }
            ExecutionRead::Unreachable => {
                // workflows cannot answer; the next sweep retries
            }
        }
        Ok(())
    }

    /// Reconciles one implementing item (the implementation track,
    /// ADR-0026 §1).
    async fn reconcile_implementation(
        &self,
        id: Uuid,
        _seq: i32,
        job_id: Option<Uuid>,
        execution_id: Option<Uuid>,
    ) -> SharedResult<()> {
        let Some(execution_id) = execution_id else {
            // implementing implies a decide committed the ids; a NULL here
            // is inconsistent — never fabricate one, skip
            return Ok(());
        };
        match self.executions.status(execution_id).await {
            ExecutionRead::Found(status) if status == "error" => {
                self.ops
                    .reconcile_implementation_terminal(id, "Failed")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(status) if status == "timed_out" => {
                self.ops
                    .reconcile_implementation_terminal(id, "TimedOut")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(status) if status == "cancelled" => {
                self.ops
                    .reconcile_implementation_terminal(id, "Cancelled")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            ExecutionRead::Found(_) => {
                // success implies the record-implementation effect landed
                // (the Story is already pr_review or beyond) or the
                // execution still runs: nothing to heal
            }
            ExecutionRead::NotFound => {
                // the decide transaction committed with these ids but the
                // start never landed: re-drive with the RECORDED ids, the
                // SAME envelope and the attempt row's persisted input. The
                // re-drive only ever fires on this NotFound arm — a fresh
                // insert, where no execution exists to hash-compare
                // against, so an existing execution's input-hash check is
                // never bypassed (a same-envelope replay dedups at the
                // workflows journal before any comparison). JSONB may
                // reorder the input's keys on the round-trip; that is
                // irrelevant on this path — the re-driven input is the same
                // JSON value, never a reconstruction from the mutable item
                // row
                let Some(job_id) = job_id else {
                    return Ok(());
                };
                let Some(attempt) = self
                    .ops
                    .store
                    .attempt_for_execution(id, execution_id)
                    .await?
                else {
                    // no attempt row for a committed implementation id is
                    // inconsistent; never fabricate the input — skip
                    tracing::warn!(%id, %execution_id, "an implementing item carries no attempt row; the re-drive is skipped");
                    return Ok(());
                };
                self.start
                    .start_workflow(
                        self.implementation_workflow.clone(),
                        execution_id,
                        job_id,
                        ids::correlation_id(id),
                        attempt.input,
                    )
                    .await?;
            }
            ExecutionRead::Unreachable => {
                // workflows cannot answer; the next sweep retries
            }
        }
        Ok(())
    }

    /// Re-drives the cancels of one cancelled item's non-terminal executions
    /// (ADR-0026 §7), then settles the chain once every recorded execution
    /// is authoritatively terminal — or its cancel answered Ok, terminal per
    /// the contract. A start is never re-driven; a transport-unknown or
    /// Err'd drive never settles; a `NotFound` execution never landed, so
    /// there is nothing to cancel — it counts as settled.
    async fn reconcile_cancelled(&self, id: Uuid, execution_ids: Vec<Uuid>) -> SharedResult<()> {
        let mut settled = true;
        for execution_id in &execution_ids {
            match self.executions.status(*execution_id).await {
                ExecutionRead::Found(status)
                    if status == "success"
                        || status == "error"
                        || status == "timed_out"
                        || status == "cancelled" =>
                {
                    // terminal: this chain is done
                }
                ExecutionRead::Found(_) => {
                    // non-terminal: drive the cancel per the envelope
                    // discipline; an Ok answer settles the chain per the
                    // contract, a Refused/Pending drive does not
                    match self
                        .ops
                        .drive_cancel(id, *execution_id)
                        .await
                        .map_err(|e| e.to_string())?
                    {
                        CancelProgress::Settled => {}
                        CancelProgress::Refused => {
                            // the Err is Final in the journal; the chain's
                            // one cancel_failed row stands (or was just
                            // written); the next sweep re-drives with a
                            // fresh envelope — never settle on an Err
                            settled = false;
                        }
                        CancelProgress::Pending => {
                            // the outcome is unknown; the next sweep
                            // re-publishes the deterministic envelope —
                            // never settle on a guess
                            settled = false;
                        }
                    }
                }
                // the execution never landed (its start never did either):
                // nothing to cancel, never re-drive a start — settled by
                // absence
                ExecutionRead::NotFound => {}
                // workflows cannot answer: the chain's state is unknown —
                // never settle on a guess, the next sweep re-reads
                ExecutionRead::Unreachable => {
                    settled = false;
                }
            }
        }
        if settled {
            self.ops
                .settle_cancel(id, &execution_ids)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Spawns the reconciler's periodic sweep.
pub fn spawn(reconciler: Arc<Reconciler>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            if let Err(error) = reconciler.sweep().await {
                tracing::warn!(error = %error, "the reconciler sweep failed");
            }
        }
    })
}
