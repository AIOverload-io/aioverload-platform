//! The reconciler (ADR-0025 §5): a bounded sweep over `in_progress` items
//! that heals both directions — a missing start is re-driven with the *same*
//! envelope (the workflows journal dedups it), and a terminal execution is
//! read back through the authoritative `GET /v0/executions/{id}` (including
//! a `Cancelled` execution that emitted no completion event), mapping
//! `Failed`/`TimedOut`/`Cancelled` to `ready` + an error activity row.
//! `Completed` implies the proposal already landed through the action
//! effect, so no other mapping exists.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::ids;
use crate::ops::Ops;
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

    /// Reads the execution's engine status as a tri-state: `Found` with the
    /// status (`pending`, `success`, `error`, `cancelled`), `NotFound` when
    /// workflows answers 404 (the execution does not exist), `Unreachable`
    /// when workflows cannot answer (a transport error or a non-404 failure)
    /// — the sweep must wait rather than mistake an outage for a missing
    /// execution.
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
            None => ExecutionRead::Unreachable,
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

/// The reconciler: one bounded sweep over the in_progress items.
pub struct Reconciler {
    /// The operations.
    ops: Arc<Ops>,
    /// The workflows start client (the missing-start re-drive).
    start: StartClient,
    /// The workflows execution reader (the authoritative terminal read).
    executions: ExecutionReader,
    /// The story-refinement workflow binding.
    story_workflow: (String, u32),
}

impl Reconciler {
    /// Assembles the reconciler.
    #[must_use]
    pub fn new(
        ops: Arc<Ops>,
        start: StartClient,
        executions: ExecutionReader,
        story_workflow: (String, u32),
    ) -> Self {
        Reconciler {
            ops,
            start,
            executions,
            story_workflow,
        }
    }

    /// Runs one sweep over the in_progress items.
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
        Ok(())
    }

    /// Reconciles one in_progress item.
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
                    .start_refinement(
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
