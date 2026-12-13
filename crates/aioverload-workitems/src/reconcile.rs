//! The reconciler (ADR-0025 §5, extended by ADR-0026 §1/§7): a bounded
//! sweep over the `in_progress`, `implementing` and `cancelled` items that
//! heals every direction —
//!
//! - `in_progress`: a missing analysis start is re-driven with the *same*
//!   envelope (the workflows journal dedups it), and a terminal execution
//!   is read back through the authoritative `GET /v0/executions/{id}`,
//!   mapping `failed`/`rejected`/`timed_out`/`cancelled` to `ready` + an
//!   error activity row. `completed` implies the proposal already landed
//!   through the action effect, so no other mapping exists.
//! - `implementing`: the same tri-state read on the implementation
//!   execution — `failed`/`rejected`/`cancelled` map to `in_review` + an
//!   error activity row (the approved proposal still stands); `NotFound`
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
//!
//! The status words read here are the workflows service's PUBLIC
//! vocabulary (F5): terminal `completed`/`failed`/`rejected`/`timed_out`/
//! `cancelled`, non-terminal `running`. The outcome-aware reading this
//! reconciler used to perform (an engine `success` yielding the business
//! outcome's word) moved INTO that vocabulary — the view maps it, so this
//! reader parses one public word and never an engine token.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::ids;
use crate::ops::{CancelProgress, Ops};
use crate::start::FlowCommandPort;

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

    /// Reads the execution's public status as a tri-state: `Found` with the
    /// status word, `NotFound` when workflows answers 404 (the execution does
    /// not exist), `Unreachable` when workflows cannot answer (a transport
    /// error or a non-404 failure) — the sweep must wait rather than
    /// mistake an outage for a missing execution.
    ///
    /// The word is the workflows service's public status (F5): terminal
    /// `completed`/`failed`/`rejected`/`timed_out`/`cancelled`, non-terminal
    /// `running`. It is already outcome-aware — a business-failed execution
    /// reads `failed`, never a success the sweep would leave alone (the
    /// engine's raw token stays in the view's `engine_status`, a technical
    /// field this reconciler never branches on).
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
        match body["status"].as_str() {
            Some(status) => ExecutionRead::Found(status.to_string()),
            // a body without a status word is not proof of anything: wait
            // for the next sweep
            None => ExecutionRead::Unreachable,
        }
    }
}

/// The authoritative execution read's tri-state (see
/// [`ExecutionReader::status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionRead {
    /// The execution exists, with its public status word (F5).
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
    /// The app-wired Flow port (the missing-start re-drive).
    start: Arc<dyn FlowCommandPort>,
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
        start: Arc<dyn FlowCommandPort>,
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
            ExecutionRead::Found(status) if status == "failed" || status == "rejected" => {
                // a failed or rejected execution is a terminal failure of
                // the analysis (F5's public words; the old reader folded
                // both into one `error` word)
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
                // completed (the proposal landed through the action effect)
                // or still running: nothing to heal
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
                // the initiator is the persisted analysis initiator read
                // verbatim (ADR-0035 §5, ADR-0036 §5) — the authenticated
                // human assigner of an imported item, the reporter of a
                // human-reported one; an execution id with a NULL initiator
                // is inconsistent (unrepresentable since migration 0006) —
                // warn and skip, never fabricate one
                let Some(initiator) = self
                    .ops
                    .store
                    .item_initiators(id)
                    .await?
                    .and_then(|(analysis, _)| analysis)
                else {
                    tracing::warn!(%id, %execution_id, "an in_progress item carries an analysis execution id but no persisted initiator; the re-drive is skipped");
                    return Ok(());
                };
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
                        initiator,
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
            ExecutionRead::Found(status) if status == "failed" || status == "rejected" => {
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
                // completed implies the record-implementation effect landed
                // (the Story is already pr_review or beyond) or the
                // execution still runs: nothing to heal
            }
            ExecutionRead::NotFound => {
                // the decide transaction committed with these ids but the
                // start never landed: re-drive with the RECORDED ids, the
                // SAME envelope and the attempt row's persisted input, never
                // a reconstruction from the mutable item row. A concurrent
                // inline start may still win the insert after the NotFound
                // read: Flow hashes the canonical jsonb key order and falls
                // back to comparing DBOS's pinned input by logical JSON
                // equality, so the JSONB key-order round-trip replays instead
                // of conflicting, while a genuinely different input still
                // conflicts (a same-envelope duplicate also dedups in the
                // workflows command journal).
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
                // the initiator is the persisted implementation initiator
                // read verbatim (ADR-0035 §5, ADR-0036 §5) — the
                // authenticated human decider of an imported item, the
                // reporter of a human-reported one; an execution id with a
                // NULL initiator is inconsistent (unrepresentable since
                // migration 0006) — warn and skip, never fabricate one (and
                // never a value rebuilt from the attempt input either)
                let Some(initiator) = self
                    .ops
                    .store
                    .item_initiators(id)
                    .await?
                    .and_then(|(_, implementation)| implementation)
                else {
                    tracing::warn!(%id, %execution_id, "an implementing item carries an implementation execution id but no persisted initiator; the re-drive is skipped");
                    return Ok(());
                };
                self.start
                    .start_workflow(
                        self.implementation_workflow.clone(),
                        execution_id,
                        job_id,
                        ids::correlation_id(id),
                        attempt.input,
                        initiator,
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
                // F5's terminal vocabulary — every public terminal word
                // settles the chain (a `running` execution does not)
                ExecutionRead::Found(status)
                    if matches!(
                        status.as_str(),
                        "completed" | "failed" | "rejected" | "timed_out" | "cancelled"
                    ) =>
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

/// Spawns the reconciler's periodic sweep as a single-executor-per-tick job
/// across all worker replicas sharing the workitems store.
pub fn spawn(
    store: crate::store::Store,
    reconciler: Arc<Reconciler>,
    owner: String,
    interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    aioverload_events::ticks::spawn_periodic(
        store,
        "workitems.reconcile",
        owner,
        interval,
        interval,
        false,
        shutdown,
        move || {
            let reconciler = reconciler.clone();
            async move {
                reconciler.sweep().await.map_err(|error| {
                    format!("the workitems reconcile sweep failed: {error}").into()
                })
            }
        },
    )
}
