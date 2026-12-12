//! The engine boundary (ADR-0018 decision 7): every DBOS touch lives here
//! and in [`crate::interpreter`]. The `dbos` schema is the sole
//! execution-state authority; this module maps engine records onto the
//! public contracts so no engine type leaks into them.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::replica::ReplicaConfig;
use dbos::{Children, DBOS, SendMessage, SendOptions, StartOptions, Timeout};
use serde_json::Value;
use uuid::Uuid;

use crate::contracts::{
    ExecutionOutcome, ExecutionStatus, ExecutionView, OutcomeStatus, StepExecutionView,
};
use crate::interpreter::{InterpretInput, InterpreterDeps, InterpreterRef, register};
use crate::replicas::ExecutorLease;

/// The engine configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// The DBOS application name.
    pub app_name: String,
    /// The DBOS application version — mandatory: nothing computes one, and
    /// recovery is version-scoped.
    pub app_version: String,
    /// The system database URL (the same Postgres the service stores its
    /// own state in; the engine owns the `dbos` schema).
    pub database_url: String,
    /// This worker's stable replica/DBOS executor identity and lease
    /// intervals (ADR-0039 §4).
    pub replica: ReplicaConfig,
}

/// The engine's record of one execution, mapped off the engine types.
#[derive(Debug, Clone)]
pub struct EngineExecution {
    /// The engine's raw status token, lowercased (`pending`, `enqueued`,
    /// `delayed`, `success`, `error`, `cancelled`,
    /// `max_recovery_attempts_exceeded`) — never exposed as a contract;
    /// mapped onto the public vocabulary by [`public_status`].
    pub status: String,
    /// The business outcome, once the workflow finished successfully.
    pub outcome: Option<ExecutionOutcome>,
    /// The pinned definition name (from the recorded input).
    pub definition_name: String,
    /// The pinned definition version (from the recorded input).
    pub definition_version: u32,
    /// The causal root (from the recorded input).
    pub correlation_id: Uuid,
    /// What caused this execution (from the recorded input) — for a child,
    /// the parent step-execution id.
    pub causation_id: Uuid,
    /// When the execution was created.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone)]
enum EngineHandle {
    /// The launched DBOS executor (worker role / standalone daemon).
    Executor(DBOS),
    /// A non-executing DBOS client for reads on an `api`-only process:
    /// no migration, no recovery, no dequeue or schedule loop.
    Reader(dbos::Client),
}

/// The running engine: the DBOS handle (executor or read-only client) plus
/// the registered interpreter when this process executes workflows.
#[derive(Clone)]
pub struct Engine {
    handle: Option<EngineHandle>,
    interpreter: Option<InterpreterRef>,
    lease: Option<Arc<ExecutorLease>>,
}

impl Engine {
    /// Boots the engine: claims the stable `(app_name, replica.id)` executor
    /// lease BEFORE `DBOS::launch()` (so DBOS's own-executor recovery only
    /// touches a dead predecessor's rows), launches, and arms the periodic
    /// dead-executor recovery sweep over expired peers.
    ///
    /// # Errors
    ///
    /// Returns the lease-claim, migration or engine boot error.
    pub async fn boot(config: &EngineConfig, deps: Arc<InterpreterDeps>) -> SharedResult<Self> {
        config.replica.validate()?;
        let pool = crate::store::connect(&config.database_url).await?;
        crate::store::migrate(&pool).await?;
        let lease = ExecutorLease::acquire(&pool, &config.app_name, &config.replica).await?;
        let mut dbos_config = dbos::Config::new(&config.app_name, &config.database_url);
        dbos_config.app_version = Some(config.app_version.clone());
        dbos_config.executor_id = Some(config.replica.id.clone());
        let dbos = DBOS::new(dbos_config);
        let interpreter = register(&dbos, deps)
            .map_err(|e| format!("failed to register the interpreter: {e}"))?;
        if let Err(error) = dbos.launch().await {
            lease.shutdown().await;
            return Err(format!("failed to launch the engine: {error}").into());
        }
        if let Err(error) = lease
            .start_recovery(
                &config.database_url,
                &config.app_version,
                config.replica.heartbeat_interval(),
            )
            .await
        {
            dbos.shutdown().await;
            lease.shutdown().await;
            return Err(error);
        }
        Ok(Engine {
            handle: Some(EngineHandle::Executor(dbos)),
            interpreter: Some(interpreter),
            lease: Some(lease),
        })
    }

    /// Connects a read-only DBOS client for an `api`-only process: reads
    /// execution status and step journals without launching an executor,
    /// running recovery, or migrating the system schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the system schema is absent or unreachable.
    pub async fn connect_reader(config: &EngineConfig) -> SharedResult<Self> {
        let client = dbos::Client::connect(dbos::ClientConfig {
            app_name: Some(config.app_name.clone()),
            ..dbos::ClientConfig::new(&config.database_url)
        })
        .await
        .map_err(|e| format!("failed to connect the read-only DBOS client: {e}"))?;
        Ok(Engine {
            handle: Some(EngineHandle::Reader(client)),
            interpreter: None,
            lease: None,
        })
    }

    /// An engine with no DBOS connection, for passive coexistence before
    /// any DBOS schema exists: reads answer empty and mutations refuse.
    #[must_use]
    pub fn disabled() -> Self {
        Engine {
            handle: None,
            interpreter: None,
            lease: None,
        }
    }

    /// Whether this process runs a launched DBOS executor.
    #[must_use]
    pub fn is_executor(&self) -> bool {
        matches!(self.handle, Some(EngineHandle::Executor(_)))
    }

    fn executor(&self) -> SharedResult<&DBOS> {
        match &self.handle {
            Some(EngineHandle::Executor(dbos)) => Ok(dbos),
            _ => Err(
                "this process runs no workflow executor (api-only or passive); worker effects must use the NATS command face"
                    .into(),
            ),
        }
    }

    /// Starts an execution: the workflow id is the execution id, the
    /// definition's deadline maps to the engine timeout. Idempotent by
    /// execution id (the engine returns the existing workflow).
    ///
    /// # Errors
    ///
    /// Returns the engine's start error.
    pub async fn start(&self, input: InterpretInput) -> SharedResult<()> {
        let interpreter = self.interpreter.as_ref().ok_or(
            "this process runs no workflow executor (api-only or passive); start executions through the NATS command face",
        )?;
        let execution_id = input.execution_id.clone();
        let timeout = input
            .definition
            .deadline_secs
            .map(|secs| Timeout::Explicit(Duration::from_secs(secs)))
            .unwrap_or_default();
        interpreter
            .start_with(
                input,
                StartOptions {
                    workflow_id: Some(&execution_id),
                    timeout,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("the engine refused to start `{execution_id}`: {e}"))?;
        Ok(())
    }

    /// Signals an execution: a message on a topic for a waiting `wait`
    /// event step, idempotent by `idempotency_key`.
    ///
    /// # Errors
    ///
    /// Returns the engine's send error.
    pub async fn signal(
        &self,
        execution_id: &str,
        topic: &str,
        payload: &Value,
        idempotency_key: Option<String>,
    ) -> SharedResult<()> {
        self.executor()?
            .send_with(
                SendMessage {
                    destination_id: execution_id,
                    message: payload,
                    topic: Some(topic),
                    idempotency_key: idempotency_key.as_deref(),
                },
                SendOptions::default(),
            )
            .await
            .map_err(|e| format!("the engine refused the signal to `{execution_id}`: {e}"))?;
        Ok(())
    }

    /// Sends a typed message to an execution (the approval decision path).
    ///
    /// # Errors
    ///
    /// Returns the engine's send error.
    pub async fn send_message<T: serde::Serialize>(
        &self,
        execution_id: &str,
        topic: &str,
        message: &T,
        idempotency_key: Option<String>,
    ) -> SharedResult<()> {
        self.executor()?
            .send_with(
                SendMessage {
                    destination_id: execution_id,
                    message,
                    topic: Some(topic),
                    idempotency_key: idempotency_key.as_deref(),
                },
                SendOptions::default(),
            )
            .await
            .map_err(|e| format!("the engine refused the message to `{execution_id}`: {e}"))?;
        Ok(())
    }

    /// Cancels an execution and everything descended from it.
    ///
    /// # Errors
    ///
    /// Returns the engine's cancel error.
    pub async fn cancel(&self, execution_id: &str) -> SharedResult<()> {
        self.executor()?
            .cancel_all(&[execution_id], Children::Include)
            .await
            .map_err(|e| format!("the engine refused to cancel `{execution_id}`: {e}"))?;
        Ok(())
    }

    /// The engine's record of one execution, mapped off the engine types.
    ///
    /// # Errors
    ///
    /// Returns the engine's read error.
    pub async fn execution(&self, execution_id: &str) -> SharedResult<Option<EngineExecution>> {
        let filter = dbos::sysdb::types::WorkflowFilter {
            workflow_ids: vec![execution_id],
            ..Default::default()
        };
        let records = match &self.handle {
            Some(EngineHandle::Executor(dbos)) => dbos.list_workflows(&filter).await,
            Some(EngineHandle::Reader(client)) => client.list_workflows(&filter).await,
            None => return Ok(None),
        }
        .map_err(|e| format!("the engine could not read `{execution_id}`: {e}"))?;
        Ok(records.into_iter().next().map(engine_execution))
    }

    /// Reads the pinned workflow input (`InterpretInput.input`) recorded by
    /// DBOS for `execution_id` — the authoritative value a replay compares
    /// against when the projection's `input_hash` differs (for example a
    /// pre-canonicalization hash or a `jsonb` key-order round-trip).
    ///
    /// # Errors
    ///
    /// Returns the engine read error, or a parse error if the recorded
    /// envelope does not match the interpreter's pinned input.
    pub async fn recorded_input(&self, execution_id: &str) -> SharedResult<Option<Value>> {
        let filter = dbos::sysdb::types::WorkflowFilter {
            workflow_ids: vec![execution_id],
            ..Default::default()
        };
        let records = match &self.handle {
            Some(EngineHandle::Executor(dbos)) => dbos.list_workflows(&filter).await,
            Some(EngineHandle::Reader(client)) => client.list_workflows(&filter).await,
            None => return Ok(None),
        }
        .map_err(|e| format!("the engine could not read the input of `{execution_id}`: {e}"))?;
        Ok(records
            .into_iter()
            .next()
            .and_then(|record| record.input)
            .map(|raw| {
                serde_json::from_str::<InterpretInput>(&raw)
                    .map(|pinned| pinned.input)
                    .map_err(|e| {
                        format!("the recorded input of `{execution_id}` does not parse: {e}")
                    })
            })
            .transpose()?)
    }

    /// The child executions of an execution (parallel branches,
    /// subworkflows), mapped off the engine types.
    ///
    /// # Errors
    ///
    /// Returns the engine's read error.
    pub async fn children(
        &self,
        execution_id: &str,
    ) -> SharedResult<Vec<(String, EngineExecution)>> {
        let filter = dbos::sysdb::types::WorkflowFilter {
            parent_workflow_ids: vec![execution_id],
            ..Default::default()
        };
        let records = match &self.handle {
            Some(EngineHandle::Executor(dbos)) => dbos.list_workflows(&filter).await,
            Some(EngineHandle::Reader(client)) => client.list_workflows(&filter).await,
            None => return Ok(Vec::new()),
        }
        .map_err(|e| format!("the engine could not read the children of `{execution_id}`: {e}"))?;
        Ok(records
            .into_iter()
            .map(|record| {
                let id = record.workflow_id.clone();
                (id, engine_execution(record))
            })
            .collect())
    }

    /// The step journal of one execution, in execution order.
    ///
    /// # Errors
    ///
    /// Returns the engine's read error.
    pub async fn steps(&self, execution_id: &str) -> SharedResult<Vec<StepExecutionView>> {
        let records = match &self.handle {
            Some(EngineHandle::Executor(dbos)) => dbos.list_workflow_steps(execution_id).await,
            Some(EngineHandle::Reader(client)) => client.list_workflow_steps(execution_id).await,
            None => return Ok(Vec::new()),
        }
        .map_err(|e| format!("the engine could not read the steps of `{execution_id}`: {e}"))?;
        let mut steps = Vec::new();
        for record in records {
            steps.push(StepExecutionView {
                step_id: record.step_id,
                name: record.step_name,
                output: record
                    .output
                    .map(|output| {
                        serde_json::from_str(&output)
                            .map_err(|e| format!("a recorded step output does not parse: {e}"))
                    })
                    .transpose()?,
                error: record.error,
                child_execution_id: record.child_workflow_id,
                started_at: record
                    .started_at
                    .and_then(|ts| chrono::DateTime::from_timestamp_millis(ts.as_epoch_ms())),
                completed_at: record
                    .completed_at
                    .and_then(|ts| chrono::DateTime::from_timestamp_millis(ts.as_epoch_ms())),
            });
        }
        Ok(steps)
    }

    /// The claimed DBOS executor id, when this engine runs an executor.
    #[must_use]
    pub fn executor_id(&self) -> Option<&str> {
        self.lease.as_ref().map(|lease| lease.executor_id())
    }

    /// Drains the engine at shutdown and releases its executor lease.
    pub async fn shutdown(&self) {
        match &self.handle {
            Some(EngineHandle::Executor(dbos)) => dbos.shutdown().await,
            Some(EngineHandle::Reader(client)) => client.close().await,
            None => {}
        }
        if let Some(lease) = &self.lease {
            lease.shutdown().await;
        }
    }
}

/// Maps an engine workflow record onto the engine-side view.
fn engine_execution(record: dbos::sysdb::types::WorkflowRecord) -> EngineExecution {
    let status = serde_json::to_value(record.status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_lowercase))
        .unwrap_or_else(|| "unknown".to_string());
    let outcome = record
        .output
        .and_then(|output| serde_json::from_str(&output).ok());
    let (definition_name, definition_version, correlation_id, causation_id) = record
        .input
        .and_then(|input| serde_json::from_str::<InterpretInput>(&input).ok())
        .map(|input| {
            (
                input.definition.name,
                input.definition.version,
                input.correlation_id,
                input.causation_id,
            )
        })
        .unwrap_or_else(|| ("unknown".to_string(), 0, Uuid::nil(), Uuid::nil()));
    EngineExecution {
        status,
        outcome,
        definition_name,
        definition_version,
        correlation_id,
        causation_id,
        created_at: chrono::DateTime::from_timestamp_millis(record.created_at.as_epoch_ms())
            .unwrap_or_else(chrono::Utc::now),
    }
}

/// Maps an engine record onto the public status vocabulary (F5): the raw
/// engine token never leaves this boundary.
///
/// - `pending`/`enqueued`/`delayed` (and any token a future engine adds
///   that this pin does not know) → `running`: the only honest public
///   claim is "no terminal fact yet" — an unrecognized state is never
///   proof of an outcome.
/// - `success` → the recorded business outcome's word. The engine's
///   "success" means "the body returned", including a *business-failed*
///   execution whose failure only the outcome carries; a `success` record
///   with no readable outcome maps to `failed` — fail-closed: completion
///   is never claimed without the proof, and the reconciler heals on the
///   surfaced failure instead of waiting forever.
/// - `error` → `failed`.
/// - `cancelled` → `cancelled`.
/// - `max_recovery_attempts_exceeded` → `failed`: the engine parked the
///   execution (no resume route exists), so it will never finish —
///   surfaced as the failure it is, never left looking alive.
#[must_use]
pub fn public_status(engine: &EngineExecution) -> ExecutionStatus {
    match engine.status.as_str() {
        "success" => match engine.outcome.as_ref().map(|outcome| outcome.status) {
            Some(OutcomeStatus::Completed) => ExecutionStatus::Completed,
            Some(OutcomeStatus::Failed) => ExecutionStatus::Failed,
            Some(OutcomeStatus::Rejected) => ExecutionStatus::Rejected,
            Some(OutcomeStatus::TimedOut) => ExecutionStatus::TimedOut,
            Some(OutcomeStatus::Cancelled) | None => ExecutionStatus::Failed,
        },
        "error" | "max_recovery_attempts_exceeded" => ExecutionStatus::Failed,
        "cancelled" => ExecutionStatus::Cancelled,
        // pending, enqueued, delayed — and anything unknown
        _ => ExecutionStatus::Running,
    }
}

/// Builds the public execution view from the projection row (ownership,
/// causality) and the engine record (status, outcome).
#[must_use]
pub fn execution_view(
    execution_id: &str,
    row: &crate::store::ExecutionRow,
    engine: &EngineExecution,
) -> ExecutionView {
    ExecutionView {
        execution_id: execution_id.to_string(),
        name: row.definition_name.clone(),
        version: u32::try_from(row.definition_version).unwrap_or(0),
        owner_id: Some(row.owner_id),
        job_id: row.job_id,
        correlation_id: row.correlation_id,
        causation_id: row.causation_id,
        status: public_status(engine),
        engine_status: Some(engine.status.clone()),
        outcome: engine.outcome.clone(),
        created_at: row.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::ExecutionStatus;

    /// A test engine record with the given raw token and outcome status.
    fn record(status: &str, outcome: Option<OutcomeStatus>) -> EngineExecution {
        EngineExecution {
            status: status.to_string(),
            outcome: outcome.map(|status| ExecutionOutcome {
                execution_id: "test".to_string(),
                status,
                context: serde_json::json!({}),
                error: None,
            }),
            definition_name: "test".to_string(),
            definition_version: 1,
            correlation_id: Uuid::nil(),
            causation_id: Uuid::nil(),
            created_at: chrono::DateTime::from_timestamp(0, 0).unwrap_or_default(),
        }
    }

    /// F5's contract test: every status the pinned engine can record maps
    /// onto the closed public vocabulary, and none of the engine-internal
    /// tokens (`success`, `error`, `pending`, `enqueued`, `delayed`,
    /// `max_recovery_attempts_exceeded`) is ever the public word — the one
    /// shared spelling is `cancelled`, a deliberate public terminal word.
    /// Iterates the engine's own enum — the real wire spellings, not a
    /// hand-copied list.
    #[test]
    fn no_engine_token_leaks_into_the_public_status() {
        let engine_statuses = [
            dbos::sysdb::types::WorkflowStatus::Pending,
            dbos::sysdb::types::WorkflowStatus::Enqueued,
            dbos::sysdb::types::WorkflowStatus::Delayed,
            dbos::sysdb::types::WorkflowStatus::Success,
            dbos::sysdb::types::WorkflowStatus::Error,
            dbos::sysdb::types::WorkflowStatus::Cancelled,
            dbos::sysdb::types::WorkflowStatus::MaxRecoveryAttemptsExceeded,
        ];
        let vocabulary: Vec<String> = [
            ExecutionStatus::Completed,
            ExecutionStatus::Failed,
            ExecutionStatus::Rejected,
            ExecutionStatus::TimedOut,
            ExecutionStatus::Cancelled,
            ExecutionStatus::Running,
        ]
        .iter()
        .filter_map(|status| {
            serde_json::to_value(*status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
        })
        .collect();
        for status in engine_statuses {
            // the read facade lowercases the serde spelling — the exact
            // string `engine_execution` produces for this record
            let token = serde_json::to_value(status)
                .ok()
                .and_then(|value| value.as_str().map(str::to_lowercase))
                .unwrap_or_default();
            let public = public_status(&record(&token, None));
            let word = serde_json::to_value(public)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            assert!(
                vocabulary.contains(&word),
                "the public status for `{token}` must be a public word, got `{word}`"
            );
            if token != "cancelled" {
                assert_ne!(
                    word, token,
                    "the public status for `{token}` must never be the raw engine token"
                );
            }
            let expected = match token.as_str() {
                "pending" | "enqueued" | "delayed" => ExecutionStatus::Running,
                "error" | "max_recovery_attempts_exceeded" => ExecutionStatus::Failed,
                "cancelled" => ExecutionStatus::Cancelled,
                _ => continue,
            };
            assert_eq!(public, expected, "the engine token `{token}`");
        }
        // the engine's `success` defers to the recorded business outcome —
        // and never claims completion without one (fail-closed)
        assert_eq!(
            public_status(&record("success", Some(OutcomeStatus::Completed))),
            ExecutionStatus::Completed
        );
        assert_eq!(
            public_status(&record("success", Some(OutcomeStatus::Failed))),
            ExecutionStatus::Failed
        );
        assert_eq!(
            public_status(&record("success", Some(OutcomeStatus::Rejected))),
            ExecutionStatus::Rejected
        );
        assert_eq!(
            public_status(&record("success", Some(OutcomeStatus::TimedOut))),
            ExecutionStatus::TimedOut
        );
        assert_eq!(
            public_status(&record("success", None)),
            ExecutionStatus::Failed,
            "a success record with no readable outcome is fail-closed to failed"
        );
        // an unknown token (a future engine state) carries no terminal fact
        assert_eq!(
            public_status(&record("parked-by-a-future-engine", None)),
            ExecutionStatus::Running
        );
    }
}
