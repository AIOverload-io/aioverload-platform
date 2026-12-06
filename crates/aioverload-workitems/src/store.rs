//! The service's own Postgres state, SQL-first (ADR-0025 §9): the type
//! catalog, the work items, the proposals, the append-only activity and the
//! shared command journal. Queries live in `queries/*.sql`, compile-time
//! checked by sqlx, the offline cache committed under `.sqlx/`. workflows
//! owns Jobs and execution state — only foreign UUIDs are stored here.

use std::time::Duration;

use aioverload_events::command::{BoxFuture, CommandBegin, IdempotencyStore};
use aioverload_shared::SharedResult;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::contracts::{Activity, ImplementationAttempt, Proposal, WorkItem, WorkItemType};

/// The command journal lease: 45 s (over the action handler's 30 s hold plus
/// margin).
pub const JOURNAL_LEASE: Duration = Duration::from_secs(45);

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
        .map_err(|e| format!("failed to connect to the workitems database: {e}"))?;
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
        .map_err(|e| format!("failed to run the workitems migrations: {e}"))?;
    Ok(())
}

/// The own-state store: one pool.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
    /// How long a command reservation lives before a crashed attempt may be
    /// retried.
    lease: Duration,
}

impl Store {
    /// Wraps an already-connected pool.
    #[must_use]
    pub fn new(pool: PgPool, lease: Duration) -> Self {
        Store { pool, lease }
    }

    /// Connects and migrates: the daemon's boot path.
    ///
    /// # Errors
    ///
    /// Returns an error when the database is unreachable or a migration fails.
    pub async fn connect_and_migrate(url: &str, lease: Duration) -> SharedResult<Self> {
        let pool = connect(url).await?;
        migrate(&pool).await?;
        Ok(Store { pool, lease })
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The type catalog.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn type_catalog(&self) -> SharedResult<Vec<WorkItemType>> {
        let rows = sqlx::query!("SELECT name, allowed_parent FROM work_item_types")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the type catalog: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| WorkItemType {
                name: row.name,
                allowed_parent: row.allowed_parent,
            })
            .collect())
    }

    /// Reads one work item.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn item(&self, id: Uuid) -> SharedResult<Option<WorkItem>> {
        let row = sqlx::query_file!("queries/item_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the item `{id}`: {e}"))?;
        Ok(row.map(|row| WorkItem {
            id: row.id,
            type_name: row.type_name,
            parent_id: row.parent_id,
            title: row.title,
            description: row.description,
            acceptance_criteria: row.acceptance_criteria,
            status: row.status,
            reporter_id: row.reporter_id,
            assignee_id: row.assignee_id,
            delegation_id: row.delegation_id,
            assignment_seq: row.assignment_seq,
            current_job_id: row.current_job_id,
            analysis_execution_id: row.analysis_execution_id,
            target_repo: row.target_repo,
            implementation_seq: row.implementation_seq,
            implementation_job_id: row.implementation_job_id,
            implementation_execution_id: row.implementation_execution_id,
            current_pr: match (row.pr_provider, row.pr_url, row.pr_ref) {
                (Some(provider), Some(url), Some(pr_ref)) => Some(crate::contracts::CurrentPr {
                    provider,
                    url,
                    pr_ref,
                }),
                _ => None,
            },
            created_at: row.created_at,
            updated_at: row.updated_at,
        }))
    }

    /// The proposals of an item.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn proposals(&self, work_item_id: Uuid) -> SharedResult<Vec<Proposal>> {
        let rows = sqlx::query_file!("queries/proposals_for_item.sql", work_item_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the proposals of `{work_item_id}`: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| Proposal {
                id: row.id,
                work_item_id: row.work_item_id,
                effect_id: row.effect_id,
                run_id: row.run_id,
                summary: row.summary,
                body: row.body,
                created_at: row.created_at,
            })
            .collect())
    }

    /// The activity history of an item.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn activity(&self, work_item_id: Uuid) -> SharedResult<Vec<Activity>> {
        let rows = sqlx::query_file!("queries/activity_for_item.sql", work_item_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the activity of `{work_item_id}`: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| Activity {
                id: row.id,
                work_item_id: row.work_item_id,
                kind: row.kind,
                actor_id: row.actor_id,
                detail: row.detail,
                created_at: row.created_at,
            })
            .collect())
    }

    /// The reconciler sweep: every in_progress item.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn in_progress_items(
        &self,
    ) -> SharedResult<Vec<(Uuid, i32, Option<Uuid>, Option<Uuid>)>> {
        let rows = sqlx::query_file!("queries/item_list_in_progress.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to sweep the in_progress items: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.id,
                    row.assignment_seq,
                    row.current_job_id,
                    row.analysis_execution_id,
                )
            })
            .collect())
    }

    /// The reconciler sweep: every implementing item.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn implementing_items(
        &self,
    ) -> SharedResult<Vec<(Uuid, i32, Option<Uuid>, Option<Uuid>)>> {
        let rows = sqlx::query_file!("queries/item_list_implementing.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to sweep the implementing items: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.id,
                    row.implementation_seq,
                    row.implementation_job_id,
                    row.implementation_execution_id,
                )
            })
            .collect())
    }

    /// The reconciler's cancel sweep: every cancelled item still carrying
    /// an execution id.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn cancelled_items(&self) -> SharedResult<Vec<(Uuid, Option<Uuid>, Option<Uuid>)>> {
        let rows = sqlx::query_file!("queries/item_list_cancelled.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to sweep the cancelled items: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.id,
                    row.analysis_execution_id,
                    row.implementation_execution_id,
                )
            })
            .collect())
    }

    /// The implementation attempts of an item, oldest first.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attempts(&self, work_item_id: Uuid) -> SharedResult<Vec<ImplementationAttempt>> {
        let rows = sqlx::query_file_as!(AttemptRow, "queries/attempts_for_item.sql", work_item_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the attempts of `{work_item_id}`: {e}"))?;
        Ok(rows.into_iter().map(attempt_from_row).collect())
    }

    /// Reads one attempt by its dedup key.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attempt(
        &self,
        work_item_id: Uuid,
        effect_id: Uuid,
    ) -> SharedResult<Option<ImplementationAttempt>> {
        let row = sqlx::query_file_as!(
            AttemptRow,
            "queries/attempt_get.sql",
            work_item_id,
            effect_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to read the attempt `{effect_id}`: {e}"))?;
        Ok(row.map(attempt_from_row))
    }

    /// Reads the attempt of one implementation execution.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attempt_for_execution(
        &self,
        work_item_id: Uuid,
        execution_id: Uuid,
    ) -> SharedResult<Option<ImplementationAttempt>> {
        let row = sqlx::query_file_as!(
            AttemptRow,
            "queries/attempt_for_execution.sql",
            work_item_id,
            execution_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to read the attempt of `{execution_id}`: {e}"))?;
        Ok(row.map(attempt_from_row))
    }

    /// Whether the Story's cancel chain already produced an executed-but-
    /// Err'd cancel (ADR-0026 §7) — the drive's envelope-discipline marker.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn cancel_failed(&self, work_item_id: Uuid) -> SharedResult<bool> {
        let row = sqlx::query_file!("queries/item_cancel_failed.sql", work_item_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the cancel marker of `{work_item_id}`: {e}"))?;
        // the IS NOT NULL expression never yields NULL; sqlx types it
        // nullable anyway
        Ok(row
            .map(|row| row.answered_err.unwrap_or(false))
            .unwrap_or(false))
    }
}

/// The shared row shape of the attempt queries (`query_file_as!`).
pub(crate) struct AttemptRow {
    id: Uuid,
    work_item_id: Uuid,
    effect_id: Uuid,
    execution_id: Uuid,
    input: serde_json::Value,
    run_id: Option<Uuid>,
    pr_provider: Option<String>,
    pr_url: Option<String>,
    pr_ref: Option<String>,
    base_sha: Option<String>,
    branch: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// Maps one attempt row onto the DTO.
fn attempt_from_row(row: AttemptRow) -> ImplementationAttempt {
    ImplementationAttempt {
        id: row.id,
        work_item_id: row.work_item_id,
        effect_id: row.effect_id,
        execution_id: row.execution_id,
        input: row.input,
        run_id: row.run_id,
        pr_provider: row.pr_provider,
        pr_url: row.pr_url,
        pr_ref: row.pr_ref,
        base_sha: row.base_sha,
        branch: row.branch,
        created_at: row.created_at,
    }
}

impl IdempotencyStore for Store {
    /// The guard's idempotence verdict, atomic in SQL: reserve-or-replay,
    /// with the lease reclaiming reservations left by a crash.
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
                                .unwrap_or(chrono::Duration::seconds(45)) =>
                {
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

impl Store {
    /// Attaches the outcome event subject to a reserved command.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attach_outcome_subject(
        &self,
        command_id: Uuid,
        subject: &str,
    ) -> SharedResult<()> {
        sqlx::query_file!("queries/journal_attach_subject.sql", command_id, subject)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to attach the outcome subject of {command_id}: {e}"))?;
        Ok(())
    }

    /// The recorded outcome event subject of a command.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn outcome_subject_of(&self, command_id: Uuid) -> SharedResult<Option<String>> {
        let row = sqlx::query_file!("queries/journal_outcome_subject.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the outcome subject of {command_id}: {e}"))?;
        Ok(row.and_then(|row| row.outcome_subject))
    }
}
