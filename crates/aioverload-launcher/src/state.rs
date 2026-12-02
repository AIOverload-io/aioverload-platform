//! Run state in Postgres, SQL-first: every agent run with its harness,
//! environment, owner and status, plus the streamed events and the recorded
//! artifacts (ADR-0008).
//!
//! Queries live in `queries/*.sql`, compile-time checked by sqlx against the
//! committed schema, the offline cache committed under `.sqlx/`. The store is
//! the source of truth of the pipeline: every phase transition persists as it
//! happens ([`Store::mark_minted`], [`Store::mark_spawned`],
//! [`Store::begin_stop`], [`Store::finish`]), so a crashed launch resumes
//! from the table — the boot reconciler ([`Store::non_terminal`]) closes
//! dangling states instead of guessing, and its sweep
//! ([`Store::env_destroy_pending`]) retries the environment destroys that
//! never confirmed ([`Store::mark_env_destroyed`]), so a failed destroy
//! leaks nothing and a confirmed one is never destroyed twice.
//!
//! Every state transition and every event append is a single conditional
//! statement — the guards ride the SQL itself, so first-writer-wins holds
//! across replicas: no non-terminal transition lands on a terminal run, no
//! event records after the close, and from `stopping` only the claiming
//! stop's `stopped` may land.
//!
//! The streamed output is the [`RunEvent`] taxonomy — the codex-rs JSONL
//! vocabulary (`thread/turn/item.*` with usage) the platform adopted as its
//! lifecycle language (ADR-0011): every adapter, ours included, maps its
//! protocol's output onto it, and `GET /v0/agents/{id}/output` replays it as
//! server-sent events.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use aioverload_shared::SharedResult;

/// Runs the embedded migrations against the database.
///
/// # Errors
///
/// Returns an error when the database is unreachable or a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the launcher migrations: {e}"))?;
    Ok(())
}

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
        .map_err(|e| format!("failed to connect to the launcher database: {e}"))?;
    Ok(pool)
}

/// The run's pipeline state.
///
/// The transitions are guarded in SQL, so the state machine holds across
/// replicas: `launching` → `running` only from `launching`
/// ([`Store::mark_spawned`]), `launching`/`running` → `stopping` for the
/// one stop that claims the run ([`Store::begin_stop`]), and exactly one
/// terminal transition ever lands ([`Store::finish`]) — from `stopping`
/// only the claiming stop's `stopped` may land, so the stop owns the
/// cleanup and the monitor's racing finalize is a no-op.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// The pipeline is in flight: authorizing, minting, provisioning.
    Launching,
    /// The harness spawned and its output is streaming.
    Running,
    /// A stop claimed the run: the harness session gets the graceful stop,
    /// then the environment is destroyed — non-terminal, so the run stays
    /// resumable and the wind-down events still record.
    Stopping,
    /// The harness completed successfully.
    Succeeded,
    /// The harness or the pipeline failed.
    Failed,
    /// Stopped by request; the environment was destroyed.
    Stopped,
}

impl RunStatus {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Launching => "launching",
            RunStatus::Running => "running",
            RunStatus::Stopping => "stopping",
            RunStatus::Succeeded => "succeeded",
            RunStatus::Failed => "failed",
            RunStatus::Stopped => "stopped",
        }
    }

    /// Parses the wire name.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown status name.
    pub fn parse(raw: &str) -> SharedResult<Self> {
        match raw {
            "launching" => Ok(RunStatus::Launching),
            "running" => Ok(RunStatus::Running),
            "stopping" => Ok(RunStatus::Stopping),
            "succeeded" => Ok(RunStatus::Succeeded),
            "failed" => Ok(RunStatus::Failed),
            "stopped" => Ok(RunStatus::Stopped),
            other => Err(format!("unknown run status `{other}`").into()),
        }
    }

    /// Whether the state is terminal: no further transition is recorded.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RunStatus::Succeeded | RunStatus::Failed | RunStatus::Stopped
        )
    }
}

/// One recorded run: the whole story of one launch.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct RunRecord {
    /// The run id.
    pub id: Uuid,
    /// The launching principal — the run's owner.
    pub owner_id: Uuid,
    /// The harness catalog id.
    pub harness: String,
    /// The adapter kind driving the harness.
    pub harness_kind: String,
    /// The task the harness was spawned with.
    pub prompt: String,
    /// The pipeline state.
    pub status: RunStatus,
    /// The sandbox environment, once created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_id: Option<Uuid>,
    /// The ours-harness session, for `ours`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// The delegated agent principal, once minted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// The delegation record, once minted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<Uuid>,
    /// The harness process exit code, when it ran to an exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The last pipeline error, when the run failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// When the run entered the store.
    pub created_at: DateTime<Utc>,
    /// When the run last changed.
    pub updated_at: DateTime<Utc>,
    /// When the harness spawned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// When the run reached a terminal state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

impl RunRecord {
    /// The owners of this resource, for the Cedar owner arm (ADR-0012): the
    /// launching principal.
    #[must_use]
    pub fn owners(&self) -> Vec<Uuid> {
        vec![self.owner_id]
    }
}

/// The event taxonomy of a run's output stream — the codex-rs JSONL
/// vocabulary (`thread/turn/item.*` with usage) every adapter maps onto
/// (ADR-0011). `data` carries the typed payload of the kind.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunEvent {
    /// The kind: `thread.started`, `turn.started`, `item.started`,
    /// `item.updated`, `item.completed`, `usage`, `turn.completed`,
    /// `turn.failed`, `exit`, `log`.
    pub kind: String,
    /// The typed payload of the kind.
    pub data: serde_json::Value,
    /// When the event was recorded.
    pub at: Option<DateTime<Utc>>,
}

impl RunEvent {
    /// A new event of one kind with its payload.
    #[must_use]
    pub fn new(kind: &str, data: serde_json::Value) -> Self {
        RunEvent {
            kind: kind.to_string(),
            data,
            at: None,
        }
    }

    /// The canonical kinds, for parsers and tests.
    pub const THREAD_STARTED: &'static str = "thread.started";
    /// The turn opened.
    pub const TURN_STARTED: &'static str = "turn.started";
    /// One work item opened.
    pub const ITEM_STARTED: &'static str = "item.started";
    /// One work item updated (a delta).
    pub const ITEM_UPDATED: &'static str = "item.updated";
    /// One work item completed.
    pub const ITEM_COMPLETED: &'static str = "item.completed";
    /// A usage report.
    pub const USAGE: &'static str = "usage";
    /// The turn completed.
    pub const TURN_COMPLETED: &'static str = "turn.completed";
    /// The turn failed.
    pub const TURN_FAILED: &'static str = "turn.failed";
    /// The harness process exited.
    pub const EXIT: &'static str = "exit";
    /// A passthrough log line (stderr, unknown shapes).
    pub const LOG: &'static str = "log";
}

/// One recorded artifact of a run.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ArtifactRecord {
    /// The artifact id.
    pub id: Uuid,
    /// The run it belongs to.
    pub run_id: Uuid,
    /// `output-log`, `event-log` or `workspace-export`.
    pub kind: String,
    /// The object-store URI.
    pub uri: String,
    /// The size in bytes, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    /// When it was recorded.
    pub created_at: DateTime<Utc>,
}

/// One recorded run event, with its per-run sequence.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SequencedEvent {
    /// The per-run sequence number.
    pub seq: i64,
    /// The event.
    pub event: RunEvent,
}

/// One terminal run whose environment destroy never confirmed — the boot
/// reconciler's sweep retries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvDestroyPending {
    /// The run.
    pub run_id: Uuid,
    /// The environment to destroy.
    pub env_id: Uuid,
}

/// The launcher store: typed functions over the committed queries.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// A store over a connected pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Store { pool }
    }

    /// The underlying pool, for migrations and test boots.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Records a run at the start of its pipeline, in [`RunStatus::Launching`].
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn create_run(
        &self,
        id: Uuid,
        owner_id: Uuid,
        harness: &str,
        harness_kind: &str,
        prompt: &str,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/run_create.sql",
            id as Uuid,
            owner_id as Uuid,
            harness as &str,
            harness_kind as &str,
            prompt as &str
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("creating the run failed: {e}"))?;
        Ok(())
    }

    /// Loads one run.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails; `None` when no run has this id.
    pub async fn run(&self, id: Uuid) -> SharedResult<Option<RunRecord>> {
        let row = sqlx::query_file_as!(RunRow, "queries/run_get.sql", id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("reading the run {id} failed: {e}"))?;
        row.map(RunRow::into_record).transpose()
    }

    /// Persists the minted delegation: the agent principal and its record.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails or matches no run.
    pub async fn mark_minted(
        &self,
        id: Uuid,
        agent_id: Uuid,
        delegation_id: Uuid,
    ) -> SharedResult<()> {
        let updated = sqlx::query_file!(
            "queries/run_mark_minted.sql",
            id as Uuid,
            agent_id as Uuid,
            delegation_id as Uuid
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("recording the delegation of run {id} failed: {e}"))?;
        updated
            .map(|_| ())
            .ok_or_else(|| format!("no run {id} to record the delegation on").into())
    }

    /// Persists the spawn: the environment (and session, for ours) and the
    /// transition to [`RunStatus::Running`] — only from
    /// [`RunStatus::Launching`]: a stop that claimed the run underneath the
    /// spawn refuses the transition (`false`), and the launch then destroys
    /// the environment it created, the one it alone knows about.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn mark_spawned(
        &self,
        id: Uuid,
        env_id: Option<Uuid>,
        session_id: Option<Uuid>,
    ) -> SharedResult<bool> {
        let updated = sqlx::query_file!(
            "queries/run_mark_spawned.sql",
            id as Uuid,
            env_id as Option<Uuid>,
            session_id as Option<Uuid>
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("recording the spawn of run {id} failed: {e}"))?;
        Ok(updated.is_some())
    }

    /// The stop claims the run: the transition to [`RunStatus::Stopping`],
    /// won by exactly one concurrent stop (the conditional update is the
    /// first-writer-wins decision, atomic across replicas). The winner
    /// drives the graceful session stop, the environment destroy and the
    /// terminal transition; the losers read the record back.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn begin_stop(&self, id: Uuid) -> SharedResult<bool> {
        let updated = sqlx::query_file!("queries/run_begin_stop.sql", id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("stopping the run {id} failed: {e}"))?;
        Ok(updated.is_some())
    }

    /// A terminal transition, with the exit code and the pipeline error.
    /// First-writer-wins: a run already terminal is a no-op, and from
    /// [`RunStatus::Stopping`] only the claiming stop's
    /// [`RunStatus::Stopped`] may land — the monitor's racing finalize is
    /// refused, so exactly one terminal transition ever happens.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn finish(
        &self,
        id: Uuid,
        status: RunStatus,
        exit_code: Option<i32>,
        error: Option<&str>,
    ) -> SharedResult<bool> {
        let closed = sqlx::query_file!(
            "queries/run_finish.sql",
            id as Uuid,
            status.as_str() as &str,
            exit_code as Option<i32>,
            error as Option<&str>
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("finishing the run {id} failed: {e}"))?;
        // first-writer-wins: the transition refuses a run already in a
        // terminal state, so `false` names the losing no-op — a stop
        // that raced the monitor, a finalizer that raced the stop
        Ok(closed.is_some())
    }

    /// Every run still in flight or dangling — the boot reconciler's input.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn non_terminal(&self) -> SharedResult<Vec<RunRecord>> {
        let rows = sqlx::query_file_as!(RunRow, "queries/runs_non_terminal.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("listing non-terminal runs failed: {e}"))?;
        rows.into_iter().map(RunRow::into_record).collect()
    }

    /// Confirms the environment destroy on a run: the reconciler's sweep
    /// never retries a confirmed environment.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn mark_env_destroyed(&self, id: Uuid) -> SharedResult<()> {
        sqlx::query_file!("queries/run_mark_env_destroyed.sql", id as Uuid)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("confirming the environment destroy of run {id} failed: {e}"))?;
        Ok(())
    }

    /// Terminal runs whose environment destroy never confirmed — the boot
    /// reconciler's sweep list. Only the launcher's own runs are listed, so
    /// an environment the launcher's runs do not reference is never
    /// touched.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn env_destroy_pending(&self) -> SharedResult<Vec<EnvDestroyPending>> {
        let rows = sqlx::query_file!("queries/runs_env_destroy_pending.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("listing the unconfirmed environment destroys failed: {e}"))?;
        rows.into_iter()
            .map(|row| {
                Ok(EnvDestroyPending {
                    run_id: row.id,
                    env_id: row
                        .env_id
                        .ok_or("the sweep listed a run without an environment")?,
                })
            })
            .collect()
    }

    /// Appends one streamed event with its per-run sequence — refused
    /// (`false`) once the run is terminal: a closed run records no more
    /// content. The guard rides the insert, so the refusal is atomic
    /// across replicas; `stopping` stays writable for the wind-down events.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails (including a sequence clash).
    pub async fn append_event(
        &self,
        run_id: Uuid,
        seq: i64,
        event: &RunEvent,
    ) -> SharedResult<bool> {
        let appended = sqlx::query_file!(
            "queries/run_event_append.sql",
            run_id as Uuid,
            seq as i64,
            &event.kind as &str,
            event.data.clone() as serde_json::Value
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("appending an event to run {run_id} failed: {e}"))?;
        Ok(appended.rows_affected() > 0)
    }

    /// Replays the events of one run after `after`, in order.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn replay(&self, run_id: Uuid, after: i64) -> SharedResult<Vec<SequencedEvent>> {
        let rows = sqlx::query_file!(
            "queries/run_events_replay.sql",
            run_id as Uuid,
            after as i64
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("replaying the events of run {run_id} failed: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| SequencedEvent {
                seq: row.seq,
                event: RunEvent {
                    kind: row.kind,
                    data: row.data,
                    at: Some(row.created_at),
                },
            })
            .collect())
    }

    /// The last sequence number recorded for one run: where a replay resumes.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn last_seq(&self, run_id: Uuid) -> SharedResult<i64> {
        let row = sqlx::query_file!("queries/run_events_last_seq.sql", run_id as Uuid)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| format!("reading the last event sequence of run {run_id} failed: {e}"))?;
        Ok(row.last_seq.unwrap_or(0))
    }

    /// Records one uploaded artifact.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn add_artifact(
        &self,
        id: Uuid,
        run_id: Uuid,
        kind: &str,
        uri: &str,
        size_bytes: Option<i64>,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/artifact_add.sql",
            id as Uuid,
            run_id as Uuid,
            kind as &str,
            uri as &str,
            size_bytes as Option<i64>
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("recording an artifact on run {run_id} failed: {e}"))?;
        Ok(())
    }

    /// The artifacts of one run, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn artifacts(&self, run_id: Uuid) -> SharedResult<Vec<ArtifactRecord>> {
        let rows = sqlx::query_file!("queries/artifacts_for_run.sql", run_id as Uuid)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("listing the artifacts of run {run_id} failed: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| ArtifactRecord {
                id: row.id,
                run_id: row.run_id,
                kind: row.kind,
                uri: row.uri,
                size_bytes: row.size_bytes,
                created_at: row.created_at,
            })
            .collect())
    }

    /// Resolves the owners of one resource kind and id, for the guard's
    /// attribute resolver (ADR-0012): `LauncherRun::<id>` resolves to the
    /// run's owner; every other kind answers unknown.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot answer — the guard fails
    /// closed on it.
    pub async fn resolve_attributes(
        &self,
        kind: &str,
        id: &str,
    ) -> SharedResult<Option<aioverload_iam::resource::ResourceAttributes>> {
        if kind != "LauncherRun" {
            return Ok(None);
        }
        let Ok(id) = Uuid::parse_str(id) else {
            return Ok(None);
        };
        let Some(run) = self.run(id).await? else {
            return Ok(None);
        };
        Ok(Some(
            aioverload_iam::resource::ResourceAttributes::owned_by(run.owners()),
        ))
    }
}

/// The row shape of the run queries, shared by the compile-time-checked
/// reads (`run_get`) and the runtime `FromRow` reads (`runs_non_terminal`).
#[derive(Debug, sqlx::FromRow)]
struct RunRow {
    id: Uuid,
    owner_id: Uuid,
    harness: String,
    harness_kind: String,
    prompt: String,
    status: String,
    env_id: Option<Uuid>,
    session_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    delegation_id: Option<Uuid>,
    exit_code: Option<i32>,
    error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
}

impl RunRow {
    /// The record form of the row.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored status name is unknown — a store
    /// written by a different version of the state machine.
    fn into_record(self) -> SharedResult<RunRecord> {
        Ok(RunRecord {
            id: self.id,
            owner_id: self.owner_id,
            harness: self.harness,
            harness_kind: self.harness_kind,
            prompt: self.prompt,
            status: RunStatus::parse(&self.status)?,
            env_id: self.env_id,
            session_id: self.session_id,
            agent_id: self.agent_id,
            delegation_id: self.delegation_id,
            exit_code: self.exit_code,
            error: self.error,
            created_at: self.created_at,
            updated_at: self.updated_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
        })
    }
}

/// The run owner metadata every lifecycle payload carries.
pub fn run_metadata(run: &RunRecord) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("harness".to_string(), run.harness.clone());
    if let Some(env_id) = run.env_id {
        metadata.insert("env_id".to_string(), env_id.to_string());
    }
    if let Some(agent_id) = run.agent_id {
        metadata.insert("agent_id".to_string(), agent_id.to_string());
    }
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_roundtrip_the_wire() -> SharedResult<()> {
        for status in [
            RunStatus::Launching,
            RunStatus::Running,
            RunStatus::Stopping,
            RunStatus::Succeeded,
            RunStatus::Failed,
            RunStatus::Stopped,
        ] {
            assert_eq!(RunStatus::parse(status.as_str())?, status);
        }
        assert!(RunStatus::parse("garbage").is_err());
        assert!(RunStatus::Succeeded.is_terminal());
        assert!(RunStatus::Failed.is_terminal());
        assert!(RunStatus::Stopped.is_terminal());
        assert!(!RunStatus::Launching.is_terminal());
        assert!(!RunStatus::Running.is_terminal());
        assert!(!RunStatus::Stopping.is_terminal());
        Ok(())
    }

    #[test]
    fn the_event_kinds_are_the_codex_vocabulary() {
        assert_eq!(RunEvent::THREAD_STARTED, "thread.started");
        assert_eq!(RunEvent::TURN_STARTED, "turn.started");
        assert_eq!(RunEvent::ITEM_COMPLETED, "item.completed");
        assert_eq!(RunEvent::USAGE, "usage");
        assert_eq!(RunEvent::TURN_COMPLETED, "turn.completed");
        assert_eq!(RunEvent::EXIT, "exit");
    }

    #[test]
    fn metadata_carries_the_harness_and_ids() {
        let run = RunRecord {
            id: Uuid::now_v7(),
            owner_id: Uuid::now_v7(),
            harness: "claude-code".into(),
            harness_kind: "claude-cli".into(),
            prompt: "do the thing".into(),
            status: RunStatus::Running,
            env_id: Some(Uuid::now_v7()),
            session_id: None,
            agent_id: Some(Uuid::now_v7()),
            delegation_id: Some(Uuid::now_v7()),
            exit_code: None,
            error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: None,
        };
        let metadata = run_metadata(&run);
        assert_eq!(
            metadata.get("harness").map(String::as_str),
            Some("claude-code")
        );
        assert!(metadata.contains_key("env_id"));
        assert!(metadata.contains_key("agent_id"));
    }
}
