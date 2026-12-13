//! The service's own Postgres state, SQL-first (ADR-0008): immutable
//! published definitions, the execution ownership/idempotence projection,
//! approval tasks, and the command guard's journal. Execution *state* is
//! never here — the engine's `dbos` schema is the sole execution-state
//! authority (ADR-0018 §3); these tables hold what the platform owns:
//! contracts, ownership, approvals and idempotence.
//!
//! Queries live in `queries/*.sql`, compile-time checked by sqlx against
//! the committed schema (`migrations/0001_init.sql`), the offline cache
//! committed under `.sqlx/`.

use std::time::Duration;

use aioverload_events::command::{BoxFuture, CommandBegin, IdempotencyStore};
use aioverload_shared::SharedResult;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::contracts::{ApprovalDecision, DefinitionRecord, PublishedDefinition};
use crate::definition::WorkflowDefinition;

/// Connects a pool with the platform's sane defaults.
///
/// # Errors
///
/// Returns an error when the database is unreachable.
pub async fn connect(url: &str) -> SharedResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .map_err(|e| format!("failed to connect to the workflows database: {e}"))?;
    Ok(pool)
}

/// Runs the embedded migrations against the database.
///
/// # Errors
///
/// Returns an error when a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the workflows migrations: {e}"))?;
    Ok(())
}

/// The execution projection row: ownership and causality, never state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRow {
    /// The pinned definition name.
    pub definition_name: String,
    /// The pinned definition version.
    pub definition_version: i32,
    /// The owning principal (the starter).
    pub owner_id: Uuid,
    /// The Job this execution belongs to, when given.
    pub job_id: Option<Uuid>,
    /// The causal root.
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
    /// The hash of the start input, for idempotent-replay comparison.
    pub input_hash: String,
    /// The human the execution is initiated for, when given at start —
    /// the resolver's `members` attribute.
    pub initiator_id: Option<Uuid>,
    /// When the execution was started.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// The fields of a new execution projection row.
#[derive(Debug, Clone)]
pub struct ExecutionInsert {
    /// The execution id.
    pub execution_id: String,
    /// The pinned definition name.
    pub definition_name: String,
    /// The pinned definition version.
    pub definition_version: u32,
    /// The owning principal (the starter).
    pub owner_id: Uuid,
    /// The Job this execution belongs to, when given.
    pub job_id: Option<Uuid>,
    /// The causal root.
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
    /// The hash of the start input, for idempotent-replay comparison.
    pub input_hash: String,
    /// The human the execution is initiated for, when given at start.
    pub initiator_id: Option<Uuid>,
}

/// The idempotence store and the own-state store: one pool.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
    /// How long a command reservation lives before a crashed attempt may be
    /// retried.
    lease: Duration,
}

impl Store {
    /// Wraps an already-connected pool (migrations are the caller's job —
    /// [`migrate`], once per database).
    #[must_use]
    pub fn new(pool: PgPool, lease: Duration) -> Self {
        Store { pool, lease }
    }

    /// The underlying pool, for tests that inspect the journal directly.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Connects and migrates: the daemon's boot path.
    ///
    /// # Errors
    ///
    /// Returns an error when the database is unreachable or a migration
    /// fails.
    pub async fn connect_and_migrate(url: &str, lease: Duration) -> SharedResult<Self> {
        let pool = connect(url).await?;
        migrate(&pool).await?;
        Ok(Store { pool, lease })
    }

    /// Publishes a new immutable definition version.
    ///
    /// # Errors
    ///
    /// Returns the validation error, a conflict when the version exists, or
    /// the database error.
    pub async fn publish_definition(
        &self,
        definition: &WorkflowDefinition,
        published_by: Uuid,
    ) -> SharedResult<PublishedDefinition> {
        definition.validate(None).map_err(|e| e.0)?;
        let canonical = serde_json::to_string(definition)
            .map_err(|e| format!("the definition does not serialize: {e}"))?;
        let hash = aioverload_events::command::payload_hash(canonical.as_bytes());
        let spec = serde_json::to_value(definition)
            .map_err(|e| format!("the definition does not serialize: {e}"))?;
        let name = definition.name.clone();
        let inserted = sqlx::query_file!(
            "queries/definition_publish.sql",
            name,
            i32::try_from(definition.version).unwrap_or(i32::MAX),
            spec,
            hash,
            published_by
        )
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(PublishedDefinition {
                name: definition.name.clone(),
                version: definition.version,
                sha256: hash,
            }),
            Err(error) => {
                let message = error.to_string();
                if message.contains("duplicate key") {
                    Err(format!(
                        "definition `{}` version {} is already published; a definition change is a new version",
                        definition.name, definition.version
                    )
                    .into())
                } else {
                    Err(format!("failed to publish the definition: {error}").into())
                }
            }
        }
    }

    /// Loads a published definition.
    ///
    /// # Errors
    ///
    /// Returns the database error or a parse error.
    pub async fn get_definition(
        &self,
        name: &str,
        version: u32,
    ) -> SharedResult<Option<WorkflowDefinition>> {
        let row = sqlx::query_file!(
            "queries/definition_get.sql",
            name,
            i32::try_from(version).unwrap_or(i32::MAX)
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to load the definition `{name}` v{version}: {e}"))?;
        row.map(|row| {
            serde_json::from_value::<WorkflowDefinition>(row.spec).map_err(|e| {
                format!("the stored definition `{name}` v{version} does not parse: {e}").into()
            })
        })
        .transpose()
    }

    /// Lists every published definition version.
    ///
    /// # Errors
    ///
    /// Returns the database error or a parse error.
    pub async fn list_definitions(&self) -> SharedResult<Vec<DefinitionRecord>> {
        let rows = sqlx::query_file!("queries/definition_list.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to list the definitions: {e}"))?;
        let mut records = Vec::new();
        for row in rows {
            records.push(DefinitionRecord {
                name: row.name,
                version: u32::try_from(row.version).unwrap_or(0),
                sha256: row.sha256,
                definition: serde_json::from_value(row.spec)
                    .map_err(|e| format!("a stored definition does not parse: {e}"))?,
                published_at: row.published_at,
            });
        }
        Ok(records)
    }

    /// The execution a Job owns, when one exists — the cardinality check
    /// (ADR-0017: one Job, one WorkflowExecution).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn execution_for_job(&self, job_id: Uuid) -> SharedResult<Option<String>> {
        let row = sqlx::query_file!("queries/execution_for_job.sql", job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the execution of job `{job_id}`: {e}"))?;
        Ok(row.map(|row| row.execution_id))
    }

    /// Claims an execution id for the projection; `true` when this caller
    /// won the claim (a fresh start), `false` when the id exists (the
    /// caller compares the row for an idempotent replay).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn insert_execution(&self, insert: &ExecutionInsert) -> SharedResult<bool> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query_file!(
            "queries/execution_insert.sql",
            insert.execution_id,
            insert.definition_name,
            i32::try_from(insert.definition_version).unwrap_or(i32::MAX),
            insert.owner_id,
            insert.job_id,
            insert.correlation_id,
            insert.causation_id,
            insert.input_hash,
            insert.initiator_id
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            format!(
                "failed to claim the execution `{}`: {e}",
                insert.execution_id
            )
        })?;
        if inserted.is_none() {
            return Ok(false);
        }
        crate::outbox::enqueue_in(&mut tx, &crate::outbox::started_event(insert)?).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Loads the execution projection row.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn get_execution(&self, execution_id: &str) -> SharedResult<Option<ExecutionRow>> {
        let row = sqlx::query_file!("queries/execution_get.sql", execution_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to load the execution `{execution_id}`: {e}"))?;
        Ok(row.map(|row| ExecutionRow {
            definition_name: row.definition_name,
            definition_version: row.definition_version,
            owner_id: row.owner_id,
            job_id: row.job_id,
            correlation_id: row.correlation_id,
            causation_id: row.causation_id,
            input_hash: row.input_hash,
            initiator_id: row.initiator_id,
            created_at: row.created_at,
        }))
    }

    /// Registers a pending approval task; idempotent on
    /// `(execution_id, step_id)`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn register_approval(
        &self,
        execution_id: &str,
        step_id: &str,
        approver: Uuid,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/approval_register.sql",
            execution_id,
            step_id,
            approver
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to register the approval `{execution_id}/{step_id}`: {e}"))?;
        Ok(())
    }

    /// Attaches the correlated reply subject to a reserved command — the
    /// handler knows it; a guard-level replay republishes the recorded
    /// reply there.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attach_reply_subject(
        &self,
        command_id: Uuid,
        reply_subject: &str,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/journal_attach_reply.sql",
            command_id,
            reply_subject
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to attach the reply subject of {command_id}: {e}"))?;
        Ok(())
    }

    /// The recorded reply subject of a command, when attached.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn reply_subject_of(&self, command_id: Uuid) -> SharedResult<Option<String>> {
        let row = sqlx::query_file!("queries/journal_reply_subject.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the reply subject of {command_id}: {e}"))?;
        Ok(row.and_then(|row| row.reply_subject))
    }

    /// Every principal assigned to an approval task on the execution,
    /// pending or decided — the coarse owner set the guard's Cedar decision
    /// checks (an idempotent replay of a recorded decision must pass it
    /// too), resolved fresh at decision time (ADR-0012). The exact step and
    /// the pending status are enforced atomically by
    /// [`Store::decide_approval`].
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn assigned_approvers(&self, execution_id: &str) -> SharedResult<Vec<Uuid>> {
        let rows = sqlx::query_file!("queries/approval_pending_approver.sql", execution_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to resolve the assigned approvers of `{execution_id}`: {e}")
            })?;
        Ok(rows.into_iter().map(|row| row.approver_id).collect())
    }

    /// Records the decision on a pending approval task; `None` when no
    /// pending task matches (already decided, or never registered).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn decide_approval(
        &self,
        execution_id: &str,
        step_id: &str,
        decision: bool,
        decided_by: Uuid,
        comment: Option<&str>,
    ) -> SharedResult<Option<ApprovalDecision>> {
        let row = sqlx::query_file!(
            "queries/approval_decide.sql",
            execution_id,
            step_id,
            decision,
            decided_by,
            comment
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to decide the approval `{execution_id}/{step_id}`: {e}"))?;
        Ok(row.and_then(|row| {
            Some(ApprovalDecision {
                execution_id: execution_id.to_string(),
                step_id: step_id.to_string(),
                approved: row.decision?,
                decided_by: row.decided_by?,
                comment: comment.map(str::to_string),
            })
        }))
    }

    /// The already-recorded decision of an approval task, when decided —
    /// the idempotent-replay read.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn decided_approval(
        &self,
        execution_id: &str,
        step_id: &str,
    ) -> SharedResult<Option<(bool, Uuid)>> {
        let row = sqlx::query_file!("queries/approval_decided.sql", execution_id, step_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the approval `{execution_id}/{step_id}`: {e}"))?;
        Ok(row.and_then(|row| Some((row.decision?, row.decided_by?))))
    }
}

impl IdempotencyStore for Store {
    /// The guard's idempotence verdict, atomic in SQL so it holds across
    /// service replicas: reserve-or-replay, with a lease reclaiming
    /// reservations left by a crash.
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            let inserted = sqlx::query_file!("queries/journal_insert.sql", command_id)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("failed to reserve the command {command_id}: {e}"))?
                .rows_affected();
            if inserted == 1 {
                return Ok(CommandBegin::Fresh);
            }
            let row = sqlx::query_file!("queries/journal_get.sql", command_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the command {command_id}: {e}"))?;
            match row {
                Some(row) if row.status == "completed" => {
                    Ok(CommandBegin::Replay(row.outcome.unwrap_or_default()))
                }
                Some(row)
                    if row.reserved_at
                        < chrono::Utc::now()
                            - chrono::Duration::from_std(self.lease)
                                .unwrap_or(chrono::Duration::seconds(30)) =>
                {
                    // a reservation left by a crash: reclaim it
                    sqlx::query_file!("queries/journal_reclaim.sql", command_id)
                        .execute(&self.pool)
                        .await
                        .map_err(|e| format!("failed to reclaim the command {command_id}: {e}"))?;
                    Ok(CommandBegin::Fresh)
                }
                _ => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            sqlx::query_file!("queries/journal_complete.sql", command_id, outcome)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("failed to complete the command {command_id}: {e}"))?;
            Ok(())
        })
    }
}
