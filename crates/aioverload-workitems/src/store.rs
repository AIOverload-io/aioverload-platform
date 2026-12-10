//! The service's own Postgres state, SQL-first (ADR-0025 §9): the type
//! catalog, the work items, the proposals, the append-only activity and
//! the shared command journal — and, since ADR-0029 §2, the Project
//! concept: the projects, their members, their repository references and
//! the items' nullable project filing. Queries live in `queries/*.sql`,
//! compile-time checked by sqlx, the offline cache committed under
//! `.sqlx/`. workflows owns Jobs and execution state — only foreign UUIDs
//! are stored here.

use std::time::Duration;

use aioverload_events::command::{BoxFuture, CommandBegin, IdempotencyStore};
use aioverload_shared::SharedResult;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::contracts::{
    Activity, ExternalWorkItemRef, ImplementationAttempt, Project, ProjectMember,
    ProjectRepository, Proposal, WorkItem, WorkItemType,
};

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
            project_id: row.project_id,
            external_ref: external_ref_from_row(
                row.provider,
                row.repository_key,
                row.external_id,
                row.external_number,
                row.url,
                row.labels,
                row.external_updated_at,
            ),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }))
    }

    /// The external reference of one item (ADR-0035 R1) — the import
    /// update path's existence check.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn external_ref(&self, item_id: Uuid) -> SharedResult<Option<ExternalWorkItemRef>> {
        let row = sqlx::query_file!("queries/external_ref_get.sql", item_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the external reference of `{item_id}`: {e}"))?;
        Ok(row.and_then(|row| {
            external_ref_from_row(
                Some(row.provider),
                Some(row.repository_key),
                Some(row.external_id),
                Some(row.external_number),
                Some(row.url),
                Some(row.labels),
                Some(row.external_updated_at),
            )
        }))
    }

    /// The persisted workflow initiators of an item (ADR-0035 §5) — the
    /// reconciler's re-drives read them verbatim; `None` when the item is
    /// unknown.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn item_initiators(
        &self,
        id: Uuid,
    ) -> SharedResult<Option<(Option<Uuid>, Option<Uuid>)>> {
        let row = sqlx::query_file!("queries/item_initiators.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the initiators of the item `{id}`: {e}"))?;
        Ok(row.map(|row| (row.analysis_initiator_id, row.implementation_initiator_id)))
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

/// Maps the nullable external-reference columns of the item reads (a LEFT
/// JOIN — every column is NULL for a platform-native item) onto the DTO:
/// `Some` only when the reference row stands. The labels JSONB parses to
/// the string list it stores; a malformed value reads as empty (the
/// column is written by the import alone, always as a string array).
fn external_ref_from_row(
    provider: Option<String>,
    repository_key: Option<String>,
    external_id: Option<String>,
    external_number: Option<String>,
    url: Option<String>,
    labels: Option<serde_json::Value>,
    external_updated_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Option<ExternalWorkItemRef> {
    match (
        provider,
        repository_key,
        external_id,
        external_number,
        url,
        external_updated_at,
    ) {
        (
            Some(provider),
            Some(repository_key),
            Some(external_id),
            Some(external_number),
            Some(url),
            Some(external_updated_at),
        ) => Some(ExternalWorkItemRef {
            provider,
            repository_key,
            external_id,
            external_number,
            url,
            labels: labels
                .and_then(|labels| serde_json::from_value(labels).ok())
                .unwrap_or_default(),
            external_updated_at,
        }),
        _ => None,
    }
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

/// The Project authorization facts (ADR-0029 §4): the owner (the `owner`
/// arm) and the members (the `members` arm), resolved fresh at decision
/// time from workitems' own tables — the attribute resolver's one source.
/// The wire DTOs ([`Project`], [`ProjectMember`], [`ProjectRepository`])
/// live in the contracts module, like [`WorkItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectAttributes {
    /// The project owner.
    pub owner_id: Uuid,
    /// The project members, oldest first; the owner is never among them
    /// (not duplicated into the member rows, §2).
    pub members: Vec<Uuid>,
}

/// A project create lost the same-id race (ADR-0029 §8, the M3 NIT): the
/// caller's existence read saw no row and a concurrent create committed
/// one before this insert reached the primary key. Retry-safe — the
/// caller replays the command and gets the standing row (same id and
/// content) or the content conflict — so the ops layer maps this to a
/// conflict (409), never an internal failure (500).
#[derive(Debug)]
pub struct ProjectIdTaken;

impl std::fmt::Display for ProjectIdTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the project id is taken by a concurrent create")
    }
}

impl std::error::Error for ProjectIdTaken {}

/// The Project storage (ADR-0029 §2/§3): the aggregate root, membership
/// and repository references, the item filing reads and the authorization
/// facts — the storage layer the M3 faces compose their operations over.
/// These are plain storage writes: validation, activity rows and events
/// belong to the ops layer (M3); every add is idempotent — the replay
/// shape returns the existing row.
///
/// The create is the one exception with a race: [`Store::create_project`]
/// has no existence read in front of it (the ops layer's pre-read is the
/// idempotence path), so a concurrent same-id create commits between the
/// pre-read and the insert and the primary key fires — reported as
/// [`ProjectIdTaken`] so the ops layer answers a conflict, never a 500
/// (the M3 NIT: retry-safe, the row stands either way).
impl Store {
    /// Creates a project and reads it back. The id is caller-supplied
    /// (the item pattern: the ops layer generates v7 when absent); the
    /// status starts `active`.
    ///
    /// # Errors
    ///
    /// [`ProjectIdTaken`] when a concurrent create committed the same id
    /// between the caller's existence read and this insert; otherwise the
    /// database error.
    pub async fn create_project(
        &self,
        id: Uuid,
        name: &str,
        description: &str,
        owner_id: Uuid,
    ) -> SharedResult<Project> {
        sqlx::query_file!(
            "queries/project_insert.sql",
            id,
            name,
            description,
            owner_id
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            // the take-race (the M3 NIT): the PK violation is retry-safe —
            // the caller replays the command and gets the standing row or
            // the content conflict — so it answers the typed error, never
            // a generic failure the faces would map to 500
            if e.as_database_error()
                .is_some_and(|db| db.is_unique_violation())
            {
                Box::new(ProjectIdTaken) as Box<dyn std::error::Error + Send + Sync>
            } else {
                format!("failed to create the project `{id}`: {e}").into()
            }
        })?;
        self.project(id)
            .await?
            .ok_or_else(|| format!("the created project `{id}` is missing").into())
    }

    /// Reads one project.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn project(&self, id: Uuid) -> SharedResult<Option<Project>> {
        let row = sqlx::query_file!("queries/project_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the project `{id}`: {e}"))?;
        Ok(row.map(|row| Project {
            id: row.id,
            name: row.name,
            description: row.description,
            owner_id: row.owner_id,
            status: row.status,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }))
    }

    /// Every project, oldest first — the unscoped read (the org-admin view
    /// and the storage tests); the list face SQL-scopes its rows through
    /// [`Store::projects_visible_to`] instead (ADR-0029 §4).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn all_projects(&self) -> SharedResult<Vec<Project>> {
        let rows = sqlx::query_file!("queries/project_list.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the projects: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| Project {
                id: row.id,
                name: row.name,
                description: row.description,
                owner_id: row.owner_id,
                status: row.status,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect())
    }

    /// Edits a project's mutable metadata (name, description), atomic
    /// first-writer-wins on the `updated_at` version the caller saw
    /// (ADR-0029 §8, the M2 review's entry gate): only the writer holding
    /// the row's current version wins; a lost race answers `false` — the
    /// caller re-reads and replays (same content) or conflicts. The
    /// optional owner transfer (`owner_id`, an org-admin-only operation at
    /// the ops layer) rides the same atomic write, so a metadata edit and
    /// an ownership change can never tear; `None` leaves the owner
    /// untouched.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn update_project(
        &self,
        id: Uuid,
        name: &str,
        description: &str,
        expected_updated_at: chrono::DateTime<chrono::Utc>,
        owner_id: Option<Uuid>,
    ) -> SharedResult<bool> {
        Ok(sqlx::query_file!(
            "queries/project_update.sql",
            id,
            name,
            description,
            expected_updated_at,
            owner_id
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to edit the project `{id}`: {e}"))?
        .rows_affected()
            == 1)
    }

    /// The list face's SQL-scoped rows (ADR-0029 §4/§8): the projects the
    /// caller owns or belongs to, oldest first; the org-admin caller
    /// (`admin`, narrowed at the handler from the guard-verified roles —
    /// the iam-server admin-vs-caller read pattern) sees every row. The
    /// scoping is a row filter, never a denial.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn projects_visible_to(
        &self,
        caller: Uuid,
        admin: bool,
    ) -> SharedResult<Vec<Project>> {
        let rows = sqlx::query_file!("queries/project_list_visible.sql", caller, admin)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to list the projects visible to `{caller}`: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| Project {
                id: row.id,
                name: row.name,
                description: row.description,
                owner_id: row.owner_id,
                status: row.status,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect())
    }

    /// The atomic first-writer-wins status change (archive/restore):
    /// only the expected current status transitions; `false` when the
    /// project is unknown or lost the race — the caller replays.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn set_project_status(
        &self,
        id: Uuid,
        to: &str,
        expected: &str,
    ) -> SharedResult<bool> {
        Ok(
            sqlx::query_file!("queries/project_set_status.sql", id, to, expected)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("failed to set the status of the project `{id}`: {e}"))?
                .rows_affected()
                == 1,
        )
    }

    /// Adds a project member — idempotent by the composite primary key:
    /// the first writer's row wins, a replayed add returns the existing
    /// row (the M3 replay shape).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn add_project_member(
        &self,
        project_id: Uuid,
        principal_id: Uuid,
        added_by: Uuid,
    ) -> SharedResult<ProjectMember> {
        sqlx::query_file!(
            "queries/project_member_insert.sql",
            project_id,
            principal_id,
            added_by
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            format!("failed to add the member `{principal_id}` to the project `{project_id}`: {e}")
        })?;
        // whether this call created the row or a replay conflicted, the
        // first writer's row is the answer
        self.project_member(project_id, principal_id)
            .await?
            .ok_or_else(|| {
                format!(
                    "the membership of `{principal_id}` in the project `{project_id}` is missing"
                )
                .into()
            })
    }

    /// Reads one membership row (the add's replay read).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn project_member(
        &self,
        project_id: Uuid,
        principal_id: Uuid,
    ) -> SharedResult<Option<ProjectMember>> {
        let row = sqlx::query_file!("queries/project_member_get.sql", project_id, principal_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to read the membership of `{principal_id}` in the project `{project_id}`: {e}")
            })?;
        Ok(row.map(|row| ProjectMember {
            project_id: row.project_id,
            principal_id: row.principal_id,
            added_by: row.added_by,
            created_at: row.created_at,
        }))
    }

    /// Removes a project member — absent-tolerant: `false` when the
    /// member was already removed (the replay shape).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn remove_project_member(
        &self,
        project_id: Uuid,
        principal_id: Uuid,
    ) -> SharedResult<bool> {
        Ok(sqlx::query_file!(
            "queries/project_member_remove.sql",
            project_id,
            principal_id
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            format!(
                "failed to remove the member `{principal_id}` from the project `{project_id}`: {e}"
            )
        })?
        .rows_affected()
            == 1)
    }

    /// The members of a project, oldest first.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn members(&self, project_id: Uuid) -> SharedResult<Vec<ProjectMember>> {
        let rows = sqlx::query_file!("queries/members_for_project.sql", project_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to read the members of the project `{project_id}`: {e}")
            })?;
        Ok(rows
            .into_iter()
            .map(|row| ProjectMember {
                project_id: row.project_id,
                principal_id: row.principal_id,
                added_by: row.added_by,
                created_at: row.created_at,
            })
            .collect())
    }

    /// Registers a project's repository reference — idempotent by
    /// `(project_id, key)`: the first writer's row wins, a replayed
    /// registration returns the existing row (the M3 replay shape).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn add_project_repository(
        &self,
        project_id: Uuid,
        key: &str,
        provider: &str,
        external_ref: Option<&str>,
        url: Option<&str>,
        added_by: Uuid,
    ) -> SharedResult<ProjectRepository> {
        sqlx::query_file!(
            "queries/project_repository_insert.sql",
            project_id,
            key,
            provider,
            external_ref,
            url,
            added_by
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            format!("failed to register the repository `{key}` on the project `{project_id}`: {e}")
        })?;
        // whether this call created the row or a replay conflicted, the
        // first writer's row is the answer
        self.project_repository(project_id, key)
            .await?
            .ok_or_else(|| {
                format!("the repository reference `{key}` of the project `{project_id}` is missing")
                    .into()
            })
    }

    /// Reads one repository reference (the registration's replay read).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn project_repository(
        &self,
        project_id: Uuid,
        key: &str,
    ) -> SharedResult<Option<ProjectRepository>> {
        let row = sqlx::query_file!("queries/project_repository_get.sql", project_id, key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to read the repository reference `{key}` of the project `{project_id}`: {e}")
            })?;
        Ok(row.map(|row| ProjectRepository {
            project_id: row.project_id,
            key: row.key,
            provider: row.provider,
            external_ref: row.external_ref,
            url: row.url,
            added_by: row.added_by,
            created_at: row.created_at,
        }))
    }

    /// Removes a project's repository reference — absent-tolerant:
    /// `false` when the reference was already removed (the replay shape).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn remove_project_repository(
        &self,
        project_id: Uuid,
        key: &str,
    ) -> SharedResult<bool> {
        Ok(sqlx::query_file!("queries/project_repository_remove.sql", project_id, key)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to remove the repository reference `{key}` of the project `{project_id}`: {e}")
            })?
            .rows_affected()
            == 1)
    }

    /// The repository references of a project, oldest first.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn repositories(&self, project_id: Uuid) -> SharedResult<Vec<ProjectRepository>> {
        let rows = sqlx::query_file!("queries/repositories_for_project.sql", project_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                format!(
                    "failed to read the repository references of the project `{project_id}`: {e}"
                )
            })?;
        Ok(rows
            .into_iter()
            .map(|row| ProjectRepository {
                project_id: row.project_id,
                key: row.key,
                provider: row.provider,
                external_ref: row.external_ref,
                url: row.url,
                added_by: row.added_by,
                created_at: row.created_at,
            })
            .collect())
    }

    /// The items filed under a project, oldest first — the same row shape
    /// as [`Store::item`].
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn project_items(&self, project_id: Uuid) -> SharedResult<Vec<WorkItem>> {
        let rows = sqlx::query_file!("queries/items_for_project.sql", project_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the items of the project `{project_id}`: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| WorkItem {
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
                    (Some(provider), Some(url), Some(pr_ref)) => {
                        Some(crate::contracts::CurrentPr {
                            provider,
                            url,
                            pr_ref,
                        })
                    }
                    _ => None,
                },
                project_id: row.project_id,
                external_ref: external_ref_from_row(
                    row.provider,
                    row.repository_key,
                    row.external_id,
                    row.external_number,
                    row.url,
                    row.labels,
                    row.external_updated_at,
                ),
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
            .collect())
    }

    /// The project an item is filed under (ADR-0029 §11): `Ok(None)` when
    /// the item is unknown, `Ok(Some(None))` when it is a legacy unfiled
    /// item. The M4 create/edit hierarchy validation reads the parent's
    /// filing from here.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn item_project(&self, id: Uuid) -> SharedResult<Option<Option<Uuid>>> {
        let row = sqlx::query_file!("queries/item_project.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the project of the item `{id}`: {e}"))?;
        Ok(row.map(|row| row.project_id))
    }

    /// The project filings of an item's children (ADR-0029 §2, M4): the
    /// one-time filing of a legacy item moves every edge below it too —
    /// a child filed under a different project would leave the hierarchy
    /// provably cross-project, so the filing reads them and refuses. The
    /// §11 backfill stays honest: file the epic first, then its stories.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn child_projects(&self, id: Uuid) -> SharedResult<Vec<Option<Uuid>>> {
        let rows = sqlx::query_file!("queries/item_child_projects.sql", id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to read the children of the item `{id}`: {e}"))?;
        Ok(rows.into_iter().map(|row| row.project_id).collect())
    }

    /// The Project authorization facts (ADR-0029 §4): the owner and the
    /// members, one read fresh at decision time — `None` when the project
    /// is unknown (the guard denies, fail closed).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn project_attributes(&self, id: Uuid) -> SharedResult<Option<ProjectAttributes>> {
        let row = sqlx::query_file!("queries/project_attributes.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to resolve the attributes of the project `{id}`: {e}"))?;
        Ok(row.map(|row| ProjectAttributes {
            owner_id: row.owner_id,
            // the aggregate is nullable in Postgres, empty when NULL (the
            // project has no members)
            members: row.members.unwrap_or_default(),
        }))
    }
}
