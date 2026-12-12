//! The operation layer both faces share (ADR-0013): one implementation of
//! publish/start/signal/cancel/query/decide, called by the HTTP handlers
//! and the NATS command handler alike — the faces can never drift apart.

use std::sync::Arc;

use uuid::Uuid;

use aioverload_shared::tracing;

use crate::contracts::{
    ApprovalDecision, DecideApprovalRequest, ExecutionDetail, ExecutionStarted, ExecutionView,
    PublishedDefinition, SignalRequest, StartExecutionRequest, StartedExecution,
};
use crate::definition::WorkflowDefinition;
use crate::engine::{self, Engine};
use crate::events::Events;
use crate::interpreter;
use crate::store::Store;

/// The operations, over the shared state.
pub struct Ops {
    /// The own-state store.
    pub store: Store,
    /// The engine boundary.
    pub engine: Engine,
    /// The lifecycle events publisher.
    pub events: Events,
    /// The effect deps the cancel's run stops publish with (ADR-0026 §7) —
    /// the same bus and service proof the interpreter's effects use.
    deps: Arc<crate::effects::EffectDeps>,
}

/// Why an operation refused.
#[derive(Debug)]
pub enum OpError {
    /// The named resource does not exist.
    NotFound(String),
    /// The id exists with different content, or the decision conflicts.
    Conflict(String),
    /// The request is malformed.
    BadRequest(String),
    /// A transient engine or dependency failure (start, signal, cancel or
    /// approval delivery): never recorded as a Final command outcome, so a
    /// redelivery of the same command id can heal once the engine recovers.
    Transient(String),
    /// Any other failure.
    Internal(String),
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::NotFound(message) => write!(f, "{message}"),
            OpError::Conflict(message) => write!(f, "{message}"),
            OpError::BadRequest(message) => write!(f, "{message}"),
            OpError::Transient(message) => write!(f, "{message}"),
            OpError::Internal(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for OpError {}

fn internal(error: impl std::fmt::Display) -> OpError {
    OpError::Internal(error.to_string())
}

fn transient(error: impl std::fmt::Display) -> OpError {
    OpError::Transient(error.to_string())
}

impl Ops {
    /// Assembles the operations over shared state.
    #[must_use]
    pub fn new(
        store: Store,
        engine: Engine,
        events: Events,
        deps: Arc<crate::effects::EffectDeps>,
    ) -> Arc<Self> {
        Arc::new(Ops {
            store,
            engine,
            events,
            deps,
        })
    }

    /// Publishes a new immutable definition version.
    ///
    /// # Errors
    ///
    /// Validation, conflict or store failures.
    pub async fn publish_definition(
        &self,
        definition: &WorkflowDefinition,
        published_by: Uuid,
    ) -> Result<PublishedDefinition, OpError> {
        self.store
            .publish_definition(definition, published_by)
            .await
            .map_err(|e| {
                let message = e.to_string();
                if message.contains("already published") {
                    OpError::Conflict(message)
                } else if message.contains("invalid workflow definition") {
                    OpError::BadRequest(message)
                } else {
                    internal(message)
                }
            })
    }

    /// Starts an execution of a published definition; idempotent by
    /// execution id (canonical `jsonb`-ordered input hash, with a logical
    /// equality fallback against DBOS's pinned input for legacy hashes).
    ///
    /// # Errors
    ///
    /// Unknown definition or invalid input (`BadRequest`), a genuinely
    /// different replay (`Conflict`), or a transient engine/approval-store
    /// failure (`Transient`, reclaimable and never journaled as Final).
    pub async fn start_execution(
        &self,
        request: &StartExecutionRequest,
        starter: Uuid,
    ) -> Result<StartedExecution, OpError> {
        let definition = self
            .store
            .get_definition(&request.name, request.version)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                OpError::BadRequest(format!(
                    "no definition `{}` version {}",
                    request.name, request.version
                ))
            })?;
        let execution_id = request
            .execution_id
            .clone()
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        // the execution id is the WorkflowExecution's id (ADR-0017): a UUID,
        // so it can ride the launcher run face's workflow_execution_id
        // coordinate; the engine's child sub-executions derive composite ids
        // from it
        execution_id.parse::<Uuid>().map_err(|_| {
            OpError::BadRequest(format!("the execution id `{execution_id}` must be a UUID"))
        })?;
        let correlation_id = request.correlation_id.unwrap_or_else(Uuid::now_v7);
        let causation_id = request.causation_id.unwrap_or(correlation_id);
        // WorkflowExecution↔Job cardinality (ADR-0017): one Job owns exactly
        // one execution; the unique index is the atomic backstop. A retry of
        // the SAME job + SAME execution falls through to the claim/replay
        // path below; only a DIFFERENT execution for the job conflicts.
        if let Some(job_id) = request.job_id
            && let Some(existing) = self
                .store
                .execution_for_job(job_id)
                .await
                .map_err(internal)?
            && existing != execution_id
        {
            return Err(OpError::Conflict(format!(
                "the job `{job_id}` already owns the execution `{existing}`; a new full-execution request creates a new job"
            )));
        }
        let input_hash = crate::canonical::canonical_input_hash(&request.input)
            .map_err(|e| internal(format!("the input does not serialize: {e}")))?;
        let pinned = interpreter::pin_input(
            &self.store,
            &execution_id,
            &definition,
            request.input.clone(),
            request.job_id,
            correlation_id,
            causation_id,
            request.initiator_id,
        )
        .await
        .map_err(|e| OpError::BadRequest(e.to_string()))?;
        // The projection claim comes FIRST: a concurrent start with
        // different content conflicts before the engine ever sees it, and a
        // crash between the claim and the engine start is healed by the
        // replay path below (which re-runs the idempotent engine start and
        // the idempotent approval registration).
        let claimed = self
            .store
            .insert_execution(&crate::store::ExecutionInsert {
                execution_id: execution_id.clone(),
                definition_name: definition.name.clone(),
                definition_version: definition.version,
                owner_id: starter,
                job_id: request.job_id,
                correlation_id,
                causation_id,
                input_hash: input_hash.clone(),
                initiator_id: request.initiator_id,
            })
            .await
            .map_err(|e| {
                let message = e.to_string();
                if message.contains("executions_job_id_key") {
                    OpError::Conflict(format!(
                        "the job `{}` already owns an execution; a new full-execution request creates a new job",
                        request.job_id.unwrap_or_default()
                    ))
                } else {
                    internal(message)
                }
            })?;
        if !claimed {
            let row = self
                .store
                .get_execution(&execution_id)
                .await
                .map_err(internal)?
                .ok_or_else(|| internal("the execution row vanished"))?;
            if row.input_hash != input_hash {
                // A stored hash may be noncanonical: written before canonical
                // hashing, or produced from a `jsonb` round-trip whose key
                // order or numeric notation differs from the inline value.
                // Only DBOS's authoritative pinned input can prove the replay
                // carries the same logical JSON — if no authoritative input
                // exists (or it genuinely differs), fail closed with 409.
                let recorded = self
                    .engine
                    .recorded_input(&execution_id)
                    .await
                    .map_err(transient)?
                    .ok_or_else(|| {
                        OpError::Conflict(format!(
                            "the execution id `{execution_id}` exists with a different input hash and no authoritative engine input to compare"
                        ))
                    })?;
                if !crate::canonical::logical_json_eq(&recorded, &request.input) {
                    return Err(OpError::Conflict(format!(
                        "the execution id `{execution_id}` exists with different content"
                    )));
                }
            }
            // the initiator is part of the start's identity: a replay of the
            // same id naming a different initiator conflicts — never a
            // silent keep-first that would lend the members arm to whoever
            // came second
            if row.definition_name != definition.name
                || row.definition_version != definition.version as i32
                || row.initiator_id != request.initiator_id
            {
                return Err(OpError::Conflict(format!(
                    "the execution id `{execution_id}` exists with different content"
                )));
            }
            // The replay path re-runs the idempotent steps, so a crash that
            // left the engine start or the approval registration undone is
            // healed by the redelivery.
            self.engine.start(pinned).await.map_err(transient)?;
            for (step_id, approver) in definition.approvals() {
                self.store
                    .register_approval(&execution_id, &step_id, approver)
                    .await
                    .map_err(transient)?;
            }
            return Ok(StartedExecution {
                execution_id,
                name: definition.name,
                version: definition.version,
                replayed: true,
            });
        }
        // The engine start is idempotent by execution id (ReturnExisting),
        // so a redelivery never doubles the workflow.
        self.engine.start(pinned).await.map_err(transient)?;
        for (step_id, approver) in definition.approvals() {
            self.store
                .register_approval(&execution_id, &step_id, approver)
                .await
                .map_err(transient)?;
        }
        self.events
            .started(&ExecutionStarted {
                execution_id: execution_id.clone(),
                name: definition.name.clone(),
                version: definition.version,
                owner_id: starter,
                job_id: request.job_id,
                correlation_id,
                causation_id,
            })
            .await;
        // the acceptance line sits with the started event: the fresh-claim path
        // is the one that created an execution, and it publishes exactly once
        tracing::info!(
            execution_id = %execution_id,
            definition = %definition.name,
            version = definition.version,
            starter = %starter,
            "the execution was accepted"
        );
        Ok(StartedExecution {
            execution_id,
            name: definition.name,
            version: definition.version,
            replayed: false,
        })
    }

    /// Signals an execution: an external event for a waiting `wait` event
    /// step.
    ///
    /// # Errors
    ///
    /// Unknown execution or engine failures.
    pub async fn signal_execution(
        &self,
        execution_id: &str,
        request: &SignalRequest,
        idempotency_key: Option<String>,
    ) -> Result<(), OpError> {
        // The topic rule is the definition's own segment rule ([a-z0-9-]):
        // it is what a `wait` event step may declare, and it makes the
        // reserved `approval:<step>` topics unsignalable — an approval is
        // decided only through the guarded decide operation, never forged
        // through a signal.
        if !crate::definition::valid_segment(&request.topic) {
            return Err(OpError::BadRequest(format!(
                "the signal topic `{}` must be [a-z0-9-]",
                request.topic
            )));
        }
        self.require_execution(execution_id).await?;
        self.engine
            .signal(
                execution_id,
                &request.topic,
                &request.payload,
                idempotency_key,
            )
            .await
            .map_err(transient)
    }

    /// Cancels an execution and its children — and, because cancelling the
    /// engine never reaches the launcher, stops every run the execution's
    /// agent steps derived (ADR-0026 §7).
    ///
    /// The cancel is also a terminal fact (F6): when the engine's record
    /// reads back `cancelled`, the handler publishes
    /// `workflows.v0.execution.completed` with `status = cancelled` under
    /// the deterministic `cancel_event_id`. The engine's `cancel_all` on an
    /// execution that already reached a terminal state is a successful
    /// no-op, so the record is re-read after the cancel and the fact goes
    /// out only on a raw `cancelled` status: an execution that completed or
    /// failed on its own publishes nothing here (its own outcome event is
    /// already the truth), while a real cancel — or its re-drive — reads
    /// back `cancelled` and (re-)publishes the SAME deterministic envelope,
    /// which subscribers deduplicate. The terminal line follows the first
    /// arrival only: the status is read before the cancel, and an execution
    /// already `cancelled` re-publishes without logging again — a retry is
    /// not a new terminal fact. Best-effort, like every lifecycle
    /// event — the interpreter's journaled `emit:outcome` step cannot run
    /// for an interrupted body (a `dbos::step` exists only inside a live
    /// workflow), so the handler-side publish is the only place the fact
    /// can come from; a crash between the engine's committed cancel and the
    /// publish loses the event, and the authoritative
    /// `GET /v0/executions/{id}` remains the truth (the reconciler heals
    /// on it, never on this event).
    ///
    /// # Errors
    ///
    /// Unknown execution, engine failures, or a failed read of the engine's
    /// record — the status read before the cancel and the re-read after it.
    pub async fn cancel_execution(&self, execution_id: &str) -> Result<(), OpError> {
        self.require_execution(execution_id).await?;
        // the pre-cancel status is what the terminal line is gated on: a
        // retried or re-driven cancel re-publishes the same deterministic
        // envelope, but an execution already `cancelled` has no new terminal
        // fact to log — one extra engine read, next to the post-cancel one
        let was_cancelled = self
            .engine
            .execution(execution_id)
            .await
            .map_err(transient)?
            .is_some_and(|record| record.status == "cancelled");
        self.engine.cancel(execution_id).await.map_err(transient)?;
        // the engine's cancel is committed; the run stops are best-effort —
        // a stop for a run that never existed is a logged, harmless refusal
        // at the launcher, and a lost one leaves the run to its natural
        // finish or to the launcher's next boot reconciler
        self.stop_agent_runs(execution_id).await;
        // `cancel_all` on an already-terminal execution is a successful
        // no-op, so the terminal fact is gated on the re-read record: only
        // a raw `cancelled` status earns the publish — a real cancel or its
        // re-drive re-publishes the SAME deterministic envelope, which
        // subscribers deduplicate; a naturally completed or failed
        // execution publishes nothing contradictory
        let record = self
            .engine
            .execution(execution_id)
            .await
            .map_err(transient)?;
        if record
            .as_ref()
            .is_some_and(|record| record.status == "cancelled")
        {
            // the publish repeats (the envelope is deterministic and the
            // subscribers deduplicate); the terminal line does not
            self.publish_cancelled(execution_id, !was_cancelled).await;
        }
        Ok(())
    }

    /// Publishes the cancel path's terminal fact (F6): best-effort, with the
    /// correlation chain of the execution's projection row. Called only once
    /// the engine's re-read record shows the raw `cancelled` status.
    ///
    /// `log` is the caller's honesty flag, not the publish's: the publish is
    /// deterministic and idempotent, so a retried or re-driven cancel must
    /// send the same envelope again, but the terminal *line* is a fact of the
    /// cancel that moved the execution — it is emitted only when this call
    /// was that cancel.
    async fn publish_cancelled(&self, execution_id: &str, log: bool) {
        if log {
            // the terminal line first: the status is a fact whether or not the
            // projection row is still readable for the event's causal chain
            crate::events::log_terminal(execution_id, crate::contracts::OutcomeStatus::Cancelled);
        }
        let row = match self.store.get_execution(execution_id).await {
            Ok(Some(row)) => row,
            Ok(None) => {
                tracing::warn!(
                    %execution_id,
                    "the cancelled execution's projection row vanished; its terminal event is skipped"
                );
                return;
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    %execution_id,
                    "the cancelled execution's projection row could not be read; its terminal event is skipped"
                );
                return;
            }
        };
        self.events
            .cancelled(&crate::contracts::ExecutionCompleted {
                execution_id: execution_id.to_string(),
                status: crate::contracts::OutcomeStatus::Cancelled,
                error: None,
                correlation_id: row.correlation_id,
                causation_id: row.causation_id,
            })
            .await;
    }

    /// Publishes `launcher.v0.run.<run_id>.cmd.stop` for every agent step
    /// of the execution's pinned definition (ADR-0026 §7), recursively —
    /// condition branches share the execution id; parallel branches and
    /// subworkflows derive their child execution ids. The workflows
    /// service owns the runs it created, so the owner arm of
    /// `launcher.agents.stop` passes. A re-driven cancel republishes the
    /// same deterministic envelopes, which the launcher's journal
    /// deduplicates.
    async fn stop_agent_runs(&self, execution_id: &str) {
        let run_ids = match self.pinned_agent_run_ids(execution_id).await {
            Ok(run_ids) => run_ids,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    %execution_id,
                    "the agent runs of the cancelled execution could not be derived; their stops are skipped"
                );
                return;
            }
        };
        for run_id in run_ids {
            crate::effects::stop_run(&self.deps, run_id).await;
        }
    }

    /// The run ids of every agent step of the execution's pinned
    /// definition, subworkflow references resolved against the store —
    /// definitions are immutable, so the resolved set is the one the start
    /// face pinned.
    async fn pinned_agent_run_ids(&self, execution_id: &str) -> Result<Vec<Uuid>, OpError> {
        let row = self
            .store
            .get_execution(execution_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no execution `{execution_id}`")))?;
        let definition = self
            .store
            .get_definition(
                &row.definition_name,
                u32::try_from(row.definition_version).map_err(internal)?,
            )
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                internal(format!(
                    "the pinned definition `{}` version {} of `{execution_id}` is gone",
                    row.definition_name, row.definition_version
                ))
            })?;
        let mut resolved = std::collections::BTreeMap::new();
        let mut queue = definition.subworkflow_refs();
        while let Some(key) = queue.pop() {
            if resolved.contains_key(&key) {
                continue;
            }
            let Some((name, version)) = key.split_once('@') else {
                continue;
            };
            let Ok(version) = version.parse() else {
                continue;
            };
            if let Some(sub) = self
                .store
                .get_definition(name, version)
                .await
                .map_err(internal)?
            {
                queue.extend(sub.subworkflow_refs());
                resolved.insert(key, sub);
            }
        }
        Ok(crate::definition::agent_run_ids(
            &definition,
            execution_id,
            &resolved,
        ))
    }

    /// The execution view: the projection plus the engine's authoritative
    /// status and outcome.
    ///
    /// # Errors
    ///
    /// Unknown execution or read failures.
    pub async fn execution_view(&self, execution_id: &str) -> Result<ExecutionView, OpError> {
        let row = self
            .store
            .get_execution(execution_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no execution `{execution_id}`")))?;
        let engine = self
            .engine
            .execution(execution_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no execution `{execution_id}`")))?;
        Ok(engine::execution_view(execution_id, &row, &engine))
    }

    /// The full execution detail: the view, the step journal and the
    /// children, from the engine's authoritative store.
    ///
    /// # Errors
    ///
    /// Unknown execution or read failures.
    pub async fn execution_detail(&self, execution_id: &str) -> Result<ExecutionDetail, OpError> {
        let view = self.execution_view(execution_id).await?;
        let steps = self.engine.steps(execution_id).await.map_err(internal)?;
        let row = self
            .store
            .get_execution(execution_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no execution `{execution_id}`")))?;
        let children = self
            .engine
            .children(execution_id)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|(child_id, child_engine)| ExecutionView {
                execution_id: child_id,
                name: child_engine.definition_name.clone(),
                version: child_engine.definition_version,
                owner_id: None,
                job_id: row.job_id,
                correlation_id: child_engine.correlation_id,
                causation_id: child_engine.causation_id,
                status: engine::public_status(&child_engine),
                engine_status: Some(child_engine.status.clone()),
                outcome: child_engine.outcome.clone(),
                created_at: child_engine.created_at,
            })
            .collect();
        Ok(ExecutionDetail {
            view,
            steps,
            children,
        })
    }

    /// Decides a pending approval. The caller's principal has already been
    /// verified by the guard (fresh owner resolution); the decision is
    /// recorded and delivered to the waiting execution.
    ///
    /// # Errors
    ///
    /// Unknown execution, no pending approval, a conflicting decision, or
    /// engine failures.
    pub async fn decide_approval(
        &self,
        execution_id: &str,
        request: &DecideApprovalRequest,
        decider: Uuid,
        _idempotency_key: Option<String>,
    ) -> Result<ApprovalDecision, OpError> {
        self.require_execution(execution_id).await?;
        // The delivery key is deterministic per decision, so a retry — a
        // redelivery, or a replay after a crash between the SQL decision and
        // the engine send — re-sends the signal without ever duplicating it
        // in the engine (the send is idempotent by this key).
        let delivery_key = format!("approval-{}-{}", execution_id, request.step_id);
        let decided = self
            .store
            .decide_approval(
                execution_id,
                &request.step_id,
                request.approved,
                decider,
                request.comment.as_deref(),
            )
            .await
            .map_err(internal)?;
        let decision = match decided {
            Some(decision) => decision,
            None => {
                // No pending task: an idempotent replay of the same decision
                // by the same principal succeeds — and re-sends the signal,
                // healing a crash that recorded the decision but never woke
                // the workflow; anything else conflicts.
                return match self
                    .store
                    .decided_approval(execution_id, &request.step_id)
                    .await
                    .map_err(internal)?
                {
                    Some((approved, decided_by))
                        if approved == request.approved && decided_by == decider =>
                    {
                        self.deliver_approval(
                            execution_id,
                            &request.step_id,
                            approved,
                            decided_by,
                            request.comment.clone(),
                            &delivery_key,
                        )
                        .await?;
                        Ok(ApprovalDecision {
                            execution_id: execution_id.to_string(),
                            step_id: request.step_id.clone(),
                            approved,
                            decided_by,
                            comment: request.comment.clone(),
                        })
                    }
                    _ => Err(OpError::Conflict(format!(
                        "no pending approval `{}` on execution `{execution_id}`",
                        request.step_id
                    ))),
                };
            }
        };
        self.deliver_approval(
            execution_id,
            &decision.step_id,
            decision.approved,
            decision.decided_by,
            decision.comment.clone(),
            &delivery_key,
        )
        .await?;
        Ok(decision)
    }

    /// Delivers a recorded decision to the waiting execution, idempotent by
    /// the deterministic delivery key.
    async fn deliver_approval(
        &self,
        execution_id: &str,
        step_id: &str,
        approved: bool,
        decided_by: Uuid,
        comment: Option<String>,
        delivery_key: &str,
    ) -> Result<(), OpError> {
        let topic = format!("approval:{step_id}");
        let signal = crate::contracts::ApprovalSignal {
            step_id: step_id.to_string(),
            approved,
            decided_by,
            comment,
        };
        self.engine
            .send_message(
                execution_id,
                &topic,
                &signal,
                Some(delivery_key.to_string()),
            )
            .await
            .map_err(transient)
    }

    /// The shared existence check.
    async fn require_execution(&self, execution_id: &str) -> Result<(), OpError> {
        self.store
            .get_execution(execution_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no execution `{execution_id}`")))?;
        Ok(())
    }

    /// Lists executions (the projection, enriched with the public status).
    ///
    /// # Errors
    ///
    /// Read failures.
    pub async fn list_executions(&self) -> Result<Vec<ExecutionView>, OpError> {
        let rows = sqlx::query_file!("queries/execution_list.sql")
            .fetch_all(self.store.pool())
            .await
            .map_err(internal)?;
        let mut views = Vec::new();
        for row in rows {
            let engine = self
                .engine
                .execution(&row.execution_id)
                .await
                .map_err(internal)?;
            let Some(engine) = engine else {
                continue;
            };
            views.push(engine::execution_view(
                &row.execution_id,
                &crate::store::ExecutionRow {
                    definition_name: row.definition_name,
                    definition_version: row.definition_version,
                    owner_id: row.owner_id,
                    job_id: row.job_id,
                    correlation_id: row.correlation_id,
                    causation_id: row.causation_id,
                    input_hash: row.input_hash,
                    initiator_id: row.initiator_id,
                    created_at: row.created_at,
                },
                &engine,
            ));
        }
        Ok(views)
    }
}
