//! Run state in Postgres, SQL-first: every agent run with its harness,
//! environment, owner and status, plus the streamed events and the recorded
//! artifacts (ADR-0008).
//!
//! Queries live in `queries/*.sql`, compile-time checked by sqlx against the
//! committed schema, the offline cache committed under `.sqlx/`. The store is
//! the source of truth of the pipeline: every phase transition persists as it
//! happens ([`Store::mark_minted`], [`Store::mark_spawned`],
//! [`Store::begin_stop`], [`Store::finish`]), so a crashed launch resumes
//! from the table — the reconciler atomically claims only reclaimable
//! non-terminal runs ([`Store::claim_expired`]) instead of guessing, and
//! its sweep claims terminal runs whose environment destroy never confirmed
//! ([`Store::claim_env_destroy`], [`Store::mark_env_destroyed`]), so a
//! failed destroy leaks nothing and a live replica's runs are never touched.
//!
//! Every state transition and every event append is a single conditional
//! statement — the guards ride the SQL itself, so first-writer-wins holds
//! across replicas: no non-terminal transition lands on a terminal run, no
//! event records after the close, and from `stopping` only the claiming
//! stop's `stopped` may land. Non-terminal runs carry an owner lease
//! ([`RunLease`], migration `0011`): only the current
//! `(owner_replica_id, fencing_epoch)` may write, finalize or confirm a
//! destroy, and reclaiming an expired (or dead same-id incarnation's) run
//! bumps the epoch so a stale owner is fenced out in the same write.
//!
//! The streamed output is the [`RunEvent`] taxonomy — the codex-rs JSONL
//! vocabulary (`thread/turn/item.*` with usage) the platform adopted as its
//! lifecycle language (ADR-0011): every adapter, ours included, maps its
//! protocol's output onto it, and `GET /v0/agents/{id}/output` replays it as
//! server-sent events.

use std::collections::BTreeMap;
use std::time::Duration;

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
    /// The Job the run belongs to (ADR-0017), for an agent step's run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<Uuid>,
    /// The workflow execution the run belongs to (ADR-0017).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_execution_id: Option<Uuid>,
    /// The agent step's execution id (ADR-0017).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_execution_id: Option<Uuid>,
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
    /// `output-log`, `event-log` or `change-set`.
    pub kind: String,
    /// The object-store URI.
    pub uri: String,
    /// The size in bytes, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    /// The SHA-256 of the stored bytes, 64 lowercase hex chars; absent on
    /// legacy rows (NULL = unverified, ADR-0027 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The content type the read route serves; absent on legacy rows
    /// (served as `application/octet-stream`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// The artifact format's schema version; absent on legacy rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<i32>,
    /// The retention class (`run-output`, `run-events`, `change-set`);
    /// absent on legacy rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_class: Option<String>,
    /// When the artifact expires, once its class carries a configured
    /// duration; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// When it was recorded.
    pub created_at: DateTime<Utc>,
}

/// The lifecycle metadata one new upload records (ADR-0027 §2) — always
/// complete for the kinds the launcher uploads; legacy rows predate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactMeta {
    /// The SHA-256 of the stored bytes, 64 lowercase hex chars.
    pub sha256: String,
    /// The content type the read route serves.
    pub content_type: String,
    /// The artifact format's schema version (1 for every kind today).
    pub schema_version: i32,
    /// The retention class.
    pub retention_class: String,
    /// When the artifact expires — `None` while its class is kept forever
    /// (retention disabled, or a class duration of 0).
    pub expires_at: Option<DateTime<Utc>>,
}

/// One artifact row as the guarded read looks it up (ADR-0027 §3): the
/// public record plus the tombstone marker the 410 decision needs — never
/// serialized, tombstoned rows stay out of every DTO.
#[derive(Debug, Clone, PartialEq)]
pub struct ArtifactLookup {
    /// The artifact record.
    pub record: ArtifactRecord,
    /// The tombstone instant; `Some` means the read answers 410 Gone.
    pub deleted_at: Option<DateTime<Utc>>,
}

/// One recorded run event, with its per-run sequence.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SequencedEvent {
    /// The per-run sequence number.
    pub seq: i64,
    /// The event.
    pub event: RunEvent,
}

/// The current fencing claim on one non-terminal (or destroy-pending
/// terminal) run (migration `0011`, ADR-0039 §4). Every write, finalize,
/// stop and destroy confirmation presents this pair in SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLease {
    /// The run this lease binds.
    pub run_id: Uuid,
    /// The stable replica id currently owning the run.
    pub owner_replica_id: String,
    /// Monotonically increasing fencing token; bumped on every adoption.
    pub fencing_epoch: i64,
}

/// One non-terminal run atomically reclaimed by the reconciler, with its
/// new fencing lease.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimedRun {
    /// The run record as claimed.
    pub record: RunRecord,
    /// The new current fencing lease owned by the reclaiming replica.
    pub lease: RunLease,
}

/// This process incarnation's exclusive claim on a stable replica id in
/// `launcher_replicas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaClaim {
    /// The stable replica id.
    pub replica_id: String,
    /// The per-process boot token holding the claim.
    pub boot_id: Uuid,
    /// The claim's fencing epoch in `launcher_replicas`.
    pub fencing_epoch: i64,
}

/// The outcome of one quota-checked event append (ADR-0027 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAppend {
    /// The event landed; the run's counters bumped atomically.
    Appended,
    /// The run is terminal: the late event lost quietly — a monitor's
    /// trailing chunks after a stop are expected, never an error.
    RefusedTerminal,
    /// Another replica adopted the run (or a stop on another replica
    /// bumped the epoch): this owner's epoch is stale, so the event lost
    /// quietly and the stale monitor must stop without touching the run.
    RefusedFenced,
    /// A quota refused the event: explicit, never a silent drop — the
    /// caller fails the run naming the limit.
    RefusedQuota(QuotaLimit),
}

/// The event quota an append hit (ADR-0027 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLimit {
    /// `events_quota.max_event_payload_bytes`: one event's payload.
    PayloadBytes,
    /// `events_quota.max_events_per_stream`: the run's event count.
    Events,
    /// `events_quota.max_stream_bytes`: the run's total payload bytes.
    Bytes,
}

impl QuotaLimit {
    /// The config key naming the limit, for the explicit refusal.
    #[must_use]
    pub fn config_key(self) -> &'static str {
        match self {
            QuotaLimit::PayloadBytes => "max_event_payload_bytes",
            QuotaLimit::Events => "max_events_per_stream",
            QuotaLimit::Bytes => "max_stream_bytes",
        }
    }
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

/// The deployment shape (ADR-0019 §1).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentShape {
    /// D1 — external containerized agent: the agent runs in the environment;
    /// the bridge is a sidecar the agent dials.
    D1,
    /// D2 — own harness: the agent is a harness session; the bridge relays
    /// to the harness session face.
    D2,
}

impl DeploymentShape {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DeploymentShape::D1 => "d1",
            DeploymentShape::D2 => "d2",
        }
    }

    /// Parses the wire name.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown shape name.
    pub fn parse(raw: &str) -> SharedResult<Self> {
        match raw {
            "d1" => Ok(DeploymentShape::D1),
            "d2" => Ok(DeploymentShape::D2),
            other => Err(format!("unknown deployment shape `{other}`").into()),
        }
    }
}

/// One recorded AgentDeployment (ADR-0017, ADR-0019): the ids of what it
/// composes — never the secret material. The deployment credential is
/// provisioned at composition, injected into the bridge container only, and
/// never persisted; re-composition re-provisions a fresh key.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct DeploymentRecord {
    /// The deployment id, generated by the launcher at composition.
    pub deployment_id: Uuid,
    /// The run that created the deployment.
    pub run_id: Uuid,
    /// The deployment owner (X).
    pub owner_id: Uuid,
    /// The deployment shape.
    pub shape: DeploymentShape,
    /// The sandbox environment the deployment's bridge runs in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_id: Option<Uuid>,
    /// D2: the harness session the bridge relays to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// D2: the deployment principal (D).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// D2: the X→D delegation the bridge's chained exchange names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<Uuid>,
    /// When the deployment was composed.
    pub created_at: DateTime<Utc>,
}

/// How many times a begin re-reads after losing a takeover race before
/// giving up honestly.
const BEGIN_ATTEMPTS: usize = 4;

/// The outcome of [`Store::begin_command`]: the first-writer-wins verdict
/// for one journaled command (ADR-0016).
#[derive(Debug)]
pub enum BeginCommand {
    /// This caller won the claim and executes now.
    Fresh,
    /// The command ran already: the stored result, replayed verbatim.
    Replay(serde_json::Value),
    /// The command failed terminally: the stored error, replayed as-is —
    /// terminal failures are never re-run.
    ReplayFailure(String),
    /// Another instance is executing this command right now.
    InProgress,
    /// The id exists with a different kind, run or payload.
    Conflict,
    /// The row is in progress past its lease: the executor crashed. The
    /// caller reconciles against the run row (adopt the terminal run,
    /// retry a stop, or fail the command honestly) after claiming the
    /// reconcile with [`Store::takeover_expired`].
    Expired,
}

/// The face-level verdict for one envelope delivery
/// ([`Store::envelope_begin`]) — the messaging twin of [`BeginCommand`],
/// keyed by the envelope id alone: the guard resolves the contract and the
/// resource, the service's operation layer owns kind and payload identity.
#[derive(Debug)]
pub enum EnvelopeBegin {
    /// No completed outcome stands: the handler runs (its operation layer
    /// performs the atomic reservation and execution).
    Fresh,
    /// A reply stands for this envelope: the recorded command reply, or a
    /// semantically equal reconstruction from the stored result when the
    /// reply itself was never recorded (the crash window, or a command the
    /// HTTP face executed).
    Replay {
        /// The run the command targets (the reply's subject).
        run_id: Uuid,
        /// The reply to republish.
        reply: serde_json::Value,
    },
    /// A live execution holds the envelope: redeliver later.
    InProgress,
}

/// One tombstoned artifact row — the retention sweep's working set
/// (ADR-0027 §4): the id and the object key to delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstonedArtifact {
    /// The artifact id.
    pub id: Uuid,
    /// The object-store key.
    pub uri: String,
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

    /// Records a run at the start of its pipeline, in [`RunStatus::Launching`],
    /// bound to `owner_replica_id` at fencing epoch 1 with a fresh lease.
    /// `initiator_id` is the human the run is initiated for — resolver-only,
    /// never surfaced on the public record.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_run(
        &self,
        id: Uuid,
        owner_id: Uuid,
        harness: &str,
        harness_kind: &str,
        prompt: &str,
        service_owned_env: bool,
        workflow: Option<(Uuid, Uuid, Uuid)>,
        initiator_id: Option<Uuid>,
        owner_replica_id: &str,
        lease_ttl: Duration,
    ) -> SharedResult<RunLease> {
        let (job_id, workflow_execution_id, step_execution_id) = match workflow {
            Some((job_id, workflow_execution_id, step_execution_id)) => (
                Some(job_id),
                Some(workflow_execution_id),
                Some(step_execution_id),
            ),
            None => (None, None, None),
        };
        let row = sqlx::query_file!(
            "queries/run_create.sql",
            id as Uuid,
            owner_id as Uuid,
            harness as &str,
            harness_kind as &str,
            prompt as &str,
            service_owned_env as bool,
            job_id as Option<Uuid>,
            workflow_execution_id as Option<Uuid>,
            step_execution_id as Option<Uuid>,
            initiator_id as Option<Uuid>,
            owner_replica_id as &str,
            lease_ttl.as_millis() as i64
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("creating the run failed: {e}"))?;
        // the run's lifecycle starts here. `harness` is the catalog id of the
        // agent the run will drive; the environment and the delegated agent are
        // minted later (the sandbox logs the environment), and the prompt is
        // never logged
        aioverload_shared::tracing::info!(
            run = %id,
            harness = %harness,
            harness_kind = %harness_kind,
            owner = %owner_id,
            "the run was created"
        );
        Ok(RunLease {
            run_id: id,
            owner_replica_id: owner_replica_id.to_string(),
            fencing_epoch: row.fencing_epoch,
        })
    }

    /// Whether the run's environment is owned by the launcher's service
    /// principal — the teardown's leg choice. Defaults to `false` (the
    /// caller-owned, HTTP-teardown shape) for a run that is gone.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn env_service_owned(&self, id: Uuid) -> SharedResult<bool> {
        let row = sqlx::query_file!("queries/run_env_service_owned.sql", id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("reading the environment ownership of run {id} failed: {e}"))?;
        Ok(row.map(|row| row.service_owned_env).unwrap_or(false))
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

    /// Persists the minted delegation: the agent principal and its record,
    /// only while `lease` is still current on a non-terminal run.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails; `Ok(false)` when the run is
    /// gone, terminal or fenced to another replica/epoch.
    pub async fn mark_minted(
        &self,
        lease: &RunLease,
        agent_id: Uuid,
        delegation_id: Uuid,
    ) -> SharedResult<bool> {
        let updated = sqlx::query_file!(
            "queries/run_mark_minted.sql",
            lease.run_id as Uuid,
            agent_id as Uuid,
            delegation_id as Uuid,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            format!(
                "recording the delegation of run {} failed: {e}",
                lease.run_id
            )
        })?;
        Ok(updated.is_some())
    }

    /// Persists the spawn: the environment (and session, for ours) and the
    /// transition to [`RunStatus::Running`] — only from
    /// [`RunStatus::Launching`] under the current `lease`: a stop or lease
    /// adoption that claimed the run underneath the spawn refuses the
    /// transition (`false`), and the launch then destroys the environment
    /// it created, the one it alone knows about.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn mark_spawned(
        &self,
        lease: &RunLease,
        env_id: Option<Uuid>,
        session_id: Option<Uuid>,
    ) -> SharedResult<bool> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query_file!(
            "queries/run_mark_spawned.sql",
            lease.run_id as Uuid,
            env_id as Option<Uuid>,
            session_id as Option<Uuid>,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("recording the spawn of run {} failed: {e}", lease.run_id))?;
        if updated.is_none() {
            return Ok(false);
        }
        let row = sqlx::query_file_as!(RunRow, "queries/run_get.sql", lease.run_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("reading the spawned run {} failed: {e}", lease.run_id))?;
        let run = row.into_record()?;
        crate::outbox::enqueue_in(&mut tx, &crate::outbox::launched_event(&run)?).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The stop claims the run: the transition to [`RunStatus::Stopping`],
    /// won by exactly one concurrent stop (the conditional update is the
    /// first-writer-wins decision, atomic across replicas). A stop by the
    /// run's current `owner_replica_id` keeps the epoch (wind-down events
    /// still record); a stop from another replica adopts ownership and
    /// bumps the epoch, fencing out the previous owner. The winner drives
    /// the graceful session stop, the environment destroy and the terminal
    /// transition; the losers read the record back.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails, or `None` when the run is
    /// missing or already terminal/stopping.
    pub async fn begin_stop(
        &self,
        id: Uuid,
        owner_replica_id: &str,
        lease_ttl: Duration,
    ) -> SharedResult<Option<RunLease>> {
        let updated = sqlx::query_file!(
            "queries/run_begin_stop.sql",
            id as Uuid,
            owner_replica_id as &str,
            lease_ttl.as_millis() as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("stopping the run {id} failed: {e}"))?;
        Ok(updated.map(|row| RunLease {
            run_id: id,
            owner_replica_id: owner_replica_id.to_string(),
            fencing_epoch: row.fencing_epoch,
        }))
    }

    /// A terminal transition, with the exit code and the pipeline error,
    /// under the current `lease`. First-writer-wins: a run already terminal
    /// or fenced to another epoch is a no-op (`false`), and from
    /// [`RunStatus::Stopping`] only the claiming stop's [`RunStatus::Stopped`]
    /// may land — the monitor's racing finalize is refused, so exactly one
    /// terminal transition ever happens. The `run.v0.completed` outbox row
    /// commits in the same transaction as the terminal transition.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn finish(
        &self,
        lease: &RunLease,
        status: RunStatus,
        exit_code: Option<i32>,
        error: Option<&str>,
    ) -> SharedResult<bool> {
        let id = lease.run_id;
        let mut tx = self.pool.begin().await?;
        let closed = sqlx::query_file!(
            "queries/run_finish.sql",
            id as Uuid,
            status.as_str() as &str,
            exit_code as Option<i32>,
            error as Option<&str>,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("finishing the run {id} failed: {e}"))?;
        // first-writer-wins: the transition refuses a run already in a
        // terminal state, so `false` names the losing no-op — a stop
        // that raced the monitor, a finalizer that raced the stop
        let Some(closed) = closed else {
            return Ok(false);
        };
        let start = closed.started_at.unwrap_or(closed.created_at);
        let duration_ms = u64::try_from((Utc::now() - start).num_milliseconds()).unwrap_or(0);
        let event = crate::outbox::completed_event(
            id,
            closed.session_id,
            closed.agent_id,
            status,
            exit_code,
            Some(duration_ms),
            &closed.harness,
            closed.env_id,
        )?;
        crate::outbox::enqueue_in(&mut tx, &event).await?;
        tx.commit().await?;
        // the run's lifecycle ends on the transition that landed, and this
        // is the one place every writer of a terminal status funnels
        // through: the monitor's finalize, the explicit stop, a launch-time
        // failure and the boot reconciler each win at most once
        match status {
            RunStatus::Succeeded => aioverload_shared::tracing::info!(
                run = %id,
                status = status.as_str(),
                "the run succeeded"
            ),
            RunStatus::Failed => aioverload_shared::tracing::error!(
                run = %id,
                status = status.as_str(),
                "the run failed"
            ),
            RunStatus::Stopped => aioverload_shared::tracing::warn!(
                run = %id,
                status = status.as_str(),
                "the run was stopped"
            ),
            // the transition above is written for terminal statuses only;
            // this arm never claims an outcome
            other => aioverload_shared::tracing::debug!(
                run = %id,
                status = other.as_str(),
                "the run changed state"
            ),
        }
        Ok(true)
    }

    /// Every run still in flight or dangling — a read-only diagnostic
    /// listing (the reconciler claims atomically through
    /// [`Store::claim_expired`]).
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

    /// Renews one non-terminal run's lease under its current `lease`.
    /// `Ok(false)` means the run closed or was adopted by another replica.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn heartbeat(&self, lease: &RunLease, lease_ttl: Duration) -> SharedResult<bool> {
        let row = sqlx::query_file!(
            "queries/run_heartbeat.sql",
            lease.run_id as Uuid,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64,
            lease_ttl.as_millis() as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("heartbeating run {} failed: {e}", lease.run_id))?;
        Ok(row.is_some())
    }

    /// Atomically claims every reclaimable non-terminal run for
    /// `owner_replica_id`, bumping each run's fencing epoch: runs whose
    /// lease is absent/expired, plus (when `include_own_incarnation` is
    /// `true` and `boot_id` holds the live `launcher_replicas` row) runs of
    /// this same replica id's dead predecessor incarnation. Excludes
    /// `exclude` (this process's active runs) and never matches another
    /// live replica's leased runs.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn claim_expired(
        &self,
        owner_replica_id: &str,
        lease_ttl: Duration,
        include_own_incarnation: bool,
        boot_id: Uuid,
        exclude: &[Uuid],
    ) -> SharedResult<Vec<ClaimedRun>> {
        let rows = sqlx::query_file_as!(
            ClaimedRunRow,
            "queries/run_claim_expired.sql",
            owner_replica_id as &str,
            lease_ttl.as_millis() as i64,
            exclude.to_vec() as Vec<Uuid>,
            include_own_incarnation as bool,
            boot_id as Uuid
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("claiming reclaimable runs failed: {e}"))?;
        rows.into_iter().map(ClaimedRunRow::into_claimed).collect()
    }

    /// Atomically claims one terminal run's unconfirmed environment destroy
    /// for `owner_replica_id`, bumping the fencing epoch so a racing stale
    /// finalizer cannot confirm it.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails, or `None` when the destroy
    /// was already confirmed, the run is missing/non-terminal, or another
    /// live owner holds the run.
    pub async fn claim_env_destroy(
        &self,
        run_id: Uuid,
        owner_replica_id: &str,
        lease_ttl: Duration,
    ) -> SharedResult<Option<RunLease>> {
        let row = sqlx::query_file!(
            "queries/run_claim_env_destroy.sql",
            run_id as Uuid,
            owner_replica_id as &str,
            lease_ttl.as_millis() as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("claiming the environment destroy of run {run_id} failed: {e}"))?;
        Ok(row.map(|row| RunLease {
            run_id,
            owner_replica_id: owner_replica_id.to_string(),
            fencing_epoch: row.fencing_epoch,
        }))
    }

    /// Claims this process incarnation's exclusive lease on `replica_id`
    /// in `launcher_replicas`. Returns `None` while a different live
    /// `boot_id` still holds a fresh lease on that id.
    ///
    /// # Errors
    ///
    /// Returns an error when the upsert fails.
    pub async fn claim_replica(
        &self,
        replica_id: &str,
        boot_id: Uuid,
        lease_ttl: Duration,
    ) -> SharedResult<Option<ReplicaClaim>> {
        let row = sqlx::query_file!(
            "queries/replica_claim.sql",
            replica_id as &str,
            boot_id as Uuid,
            lease_ttl.as_millis() as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("claiming replica `{replica_id}` failed: {e}"))?;
        Ok(row.map(|row| ReplicaClaim {
            replica_id: replica_id.to_string(),
            boot_id,
            fencing_epoch: row.fencing_epoch,
        }))
    }

    /// Renews this incarnation's replica identity lease. `Ok(false)` means
    /// the identity is no longer held by this `boot_id`.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn heartbeat_replica(
        &self,
        claim: &ReplicaClaim,
        lease_ttl: Duration,
    ) -> SharedResult<bool> {
        let row = sqlx::query_file!(
            "queries/replica_heartbeat.sql",
            &claim.replica_id as &str,
            claim.boot_id as Uuid,
            claim.fencing_epoch as i64,
            lease_ttl.as_millis() as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("heartbeating replica `{}` failed: {e}", claim.replica_id))?;
        Ok(row.is_some())
    }

    /// Releases this incarnation's replica identity lease on a clean drain
    /// so a restarted process with the same stable id can claim it at once.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn release_replica(&self, claim: &ReplicaClaim) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/replica_release.sql",
            &claim.replica_id as &str,
            claim.boot_id as Uuid
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("releasing replica `{}` failed: {e}", claim.replica_id))?;
        Ok(())
    }

    /// Confirms the environment destroy on a terminal run under the current
    /// `lease`: the reconciler's sweep never retries a confirmed environment,
    /// and a stale epoch cannot confirm one.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn mark_env_destroyed(&self, lease: &RunLease) -> SharedResult<bool> {
        let row = sqlx::query_file!(
            "queries/run_mark_env_destroyed.sql",
            lease.run_id as Uuid,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            format!(
                "confirming the environment destroy of run {} failed: {e}",
                lease.run_id
            )
        })?;
        Ok(row.is_some())
    }

    /// Reads one run's status without loading the full record — the
    /// cross-replica output follow's terminal check.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn run_status(&self, id: Uuid) -> SharedResult<Option<RunStatus>> {
        let row = sqlx::query_file!("queries/run_status.sql", id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("reading the status of run {id} failed: {e}"))?;
        row.map(|row| RunStatus::parse(&row.status)).transpose()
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

    /// Claims `command_id` for `(run_id, kind, request_hash)`; see
    /// [`BeginCommand`] for the outcomes. `lease` bounds how long a crashed
    /// executor blocks the id before the caller reconciles. The transient
    /// retry is settled here (exactly one redelivery takes over); the
    /// expired row is returned as [`BeginCommand::Expired`] for the caller
    /// to reconcile against the run row — the journal never decides a
    /// run's semantics by itself.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails, or when the begin cannot
    /// settle after losing takeover races repeatedly.
    pub async fn begin_command(
        &self,
        command_id: Uuid,
        run_id: Uuid,
        kind: &str,
        request_hash: &str,
        lease: Duration,
    ) -> SharedResult<BeginCommand> {
        for _ in 0..BEGIN_ATTEMPTS {
            let inserted = sqlx::query_file!(
                "queries/cmd_begin.sql",
                command_id,
                run_id,
                kind,
                request_hash,
                lease.as_secs_f64()
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to begin the command {command_id}: {e}"))?;
            if inserted.is_some() {
                return Ok(BeginCommand::Fresh);
            }
            let Some(row) = sqlx::query_file!("queries/cmd_get.sql", command_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the command {command_id}: {e}"))?
            else {
                continue;
            };
            if row.run_id != run_id || row.kind != kind || row.request_hash != request_hash {
                return Ok(BeginCommand::Conflict);
            }
            match row.status.as_str() {
                "completed" => {
                    let result = row.result.ok_or_else(|| {
                        format!("the command {command_id} completed without a stored result")
                    })?;
                    return Ok(BeginCommand::Replay(result));
                }
                "failed_terminal" => {
                    return Ok(BeginCommand::ReplayFailure(
                        row.error
                            .unwrap_or_else(|| "the command failed terminally".to_string()),
                    ));
                }
                "failed_transient" => {
                    let taken = sqlx::query_file!(
                        "queries/cmd_takeover_retry.sql",
                        command_id,
                        lease.as_secs_f64()
                    )
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| format!("failed to retry the command {command_id}: {e}"))?;
                    if taken.is_some() {
                        return Ok(BeginCommand::Fresh);
                    }
                }
                _ => {
                    if row.lease_fresh.unwrap_or(false) {
                        return Ok(BeginCommand::InProgress);
                    }
                    return Ok(BeginCommand::Expired);
                }
            }
            // a concurrent redelivery won the takeover: re-read and settle
        }
        Err(
            format!("the command {command_id} did not settle after {BEGIN_ATTEMPTS} attempts")
                .into(),
        )
    }

    /// The crash-reconcile claim behind [`BeginCommand::Expired`]: exactly
    /// one concurrent redelivery takes the expired row over (a fresh
    /// lease) and reconciles it; the losers re-read and settle.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails.
    pub async fn takeover_expired(&self, command_id: Uuid, lease: Duration) -> SharedResult<bool> {
        Ok(sqlx::query_file!(
            "queries/cmd_takeover_expired.sql",
            command_id,
            lease.as_secs_f64()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to take over the command {command_id}: {e}"))?
        .is_some())
    }

    /// Records the command's result: replayed verbatim on every redelivery.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is no longer in flight — a
    /// concurrent reconcile settled it, so the executor reports its
    /// outcome as lost rather than overwrite — or when the database fails.
    pub async fn complete_command(
        &self,
        command_id: Uuid,
        result: &serde_json::Value,
    ) -> SharedResult<()> {
        let updated = sqlx::query_file!("queries/cmd_complete.sql", command_id, result)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to complete the command {command_id}: {e}"))?;
        if updated.is_none() {
            return Err(format!(
                "the command {command_id} was reconciled while it executed; \
                 its outcome could not be recorded"
            )
            .into());
        }
        Ok(())
    }

    /// Records a failure of an in-flight command: transient (the next
    /// redelivery retries) or terminal (replayed as-is, never re-run).
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails; a row that is no longer
    /// in flight is ignored (the failure is moot).
    pub async fn fail_command(
        &self,
        command_id: Uuid,
        transient: bool,
        error: &str,
    ) -> SharedResult<()> {
        let status = if transient {
            "failed_transient"
        } else {
            "failed_terminal"
        };
        sqlx::query_file!("queries/cmd_fail.sql", command_id, status, error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the failure of {command_id}: {e}"))?;
        Ok(())
    }

    /// The run id an envelope's committed journal row targets, read by
    /// `StoreIdempotency::publish_recorded` after the outcome is durable.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn envelope_run_id(&self, command_id: Uuid) -> SharedResult<Option<Uuid>> {
        let row = sqlx::query_file!("queries/cmd_envelope_get.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the envelope {command_id}: {e}"))?;
        Ok(row.map(|row| row.run_id))
    }

    /// The envelope-level verdict for the messaging face: what a redelivery
    /// of the envelope `command_id` should see. Read-only by design — the
    /// atomic reservation stays in [`Store::begin_command`], which the
    /// handler's operation layer performs, so there is exactly one
    /// idempotence mechanism and one executor.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot answer; the caller fails
    /// closed.
    pub async fn envelope_begin(&self, command_id: Uuid) -> SharedResult<EnvelopeBegin> {
        let Some(row) = sqlx::query_file!("queries/cmd_envelope_get.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the envelope {command_id}: {e}"))?
        else {
            return Ok(EnvelopeBegin::Fresh);
        };
        let reply_of = |outcome: serde_json::Value| serde_json::json!({ "command_id": command_id, "outcome": outcome });
        match row.status.as_str() {
            "completed" => {
                let reply = match row.reply {
                    Some(reply) => reply,
                    // the crash window (or an HTTP-executed command): the
                    // stored result reconstructs a semantically equal reply
                    None => reply_of(serde_json::json!({
                        "Ok": row.result.unwrap_or(serde_json::Value::Null),
                    })),
                };
                Ok(EnvelopeBegin::Replay {
                    run_id: row.run_id,
                    reply,
                })
            }
            "failed_terminal" => {
                let reason = row
                    .error
                    .unwrap_or_else(|| "the command failed terminally".to_string());
                Ok(EnvelopeBegin::Replay {
                    run_id: row.run_id,
                    reply: reply_of(serde_json::json!({ "Err": reason })),
                })
            }
            "failed_transient" => Ok(EnvelopeBegin::Fresh),
            _ => {
                if row.lease_fresh.unwrap_or(false) {
                    Ok(EnvelopeBegin::InProgress)
                } else {
                    // expired: the operation layer reconciles it honestly
                    Ok(EnvelopeBegin::Fresh)
                }
            }
        }
    }

    /// Records the exact reply a command face answered, for verbatim replay
    /// of the envelope. Bookkeeping, not a state transition; zero rows
    /// updated is valid (a command whose envelope id differs from its run
    /// id has no row here — the run-level journal stays the authority).
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails.
    pub async fn record_reply(
        &self,
        command_id: Uuid,
        reply: &serde_json::Value,
    ) -> SharedResult<()> {
        sqlx::query_file!("queries/cmd_record_reply.sql", command_id, reply)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the reply of {command_id}: {e}"))?;
        Ok(())
    }

    /// Appends one streamed event with its per-run sequence under the run's
    /// event quota (ADR-0027 §6): the parent row's counters bump in the same
    /// statement as the insert, so the check is atomic across replicas —
    /// two racing appends serialize on the run row and can never both pass
    /// at the boundary. Refused once the run is terminal (`stopping` stays
    /// writable for the wind-down events) and once a quota is exceeded; the
    /// refusal is classified, never silent. The per-event payload cap is
    /// checked in code before the statement — cheap, no DB round-trip.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails (including a sequence clash)
    /// or a refusal cannot be classified honestly.
    pub async fn append_event(
        &self,
        lease: &RunLease,
        seq: i64,
        event: &RunEvent,
        quota: &crate::config::EventsQuotaConfig,
    ) -> SharedResult<EventAppend> {
        let run_id = lease.run_id;
        let payload_len = serde_json::to_vec(&event.data)
            .map_err(|e| format!("the event payload does not serialize: {e}"))?
            .len() as i64;
        if payload_len > quota.max_event_payload_bytes {
            return Ok(EventAppend::RefusedQuota(QuotaLimit::PayloadBytes));
        }
        let appended = sqlx::query_file!(
            "queries/run_event_append.sql",
            run_id as Uuid,
            seq as i64,
            &event.kind as &str,
            event.data.clone() as serde_json::Value,
            payload_len,
            quota.max_events_per_stream,
            quota.max_stream_bytes,
            &lease.owner_replica_id as &str,
            lease.fencing_epoch as i64
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("appending an event to run {run_id} failed: {e}"))?;
        if appended.rows_affected() > 0 {
            return Ok(EventAppend::Appended);
        }
        // zero rows is ambiguous — terminal, fenced or quota: one
        // diagnostic read classifies, off the hot path (refusals only)
        let row = sqlx::query_file!("queries/run_event_refusal.sql", run_id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("classifying the refused append of run {run_id} failed: {e}"))?;
        let Some(row) = row else {
            // the run is gone: a closed run records no more content
            return Ok(EventAppend::RefusedTerminal);
        };
        if matches!(row.status.as_str(), "succeeded" | "failed" | "stopped") {
            return Ok(EventAppend::RefusedTerminal);
        }
        if row.owner_replica_id.as_deref() != Some(lease.owner_replica_id.as_str())
            || row.fencing_epoch != lease.fencing_epoch
        {
            return Ok(EventAppend::RefusedFenced);
        }
        if row.events_count >= quota.max_events_per_stream {
            return Ok(EventAppend::RefusedQuota(QuotaLimit::Events));
        }
        if row.events_bytes + payload_len > quota.max_stream_bytes {
            return Ok(EventAppend::RefusedQuota(QuotaLimit::Bytes));
        }
        Err(format!(
            "the append of run {run_id} was refused but neither a terminal status nor a quota explains it"
        )
        .into())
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

    /// Records one uploaded artifact with its lifecycle metadata
    /// (ADR-0027 §2).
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
        meta: &ArtifactMeta,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/artifact_add.sql",
            id as Uuid,
            run_id as Uuid,
            kind as &str,
            uri as &str,
            size_bytes as Option<i64>,
            &meta.sha256 as &str,
            &meta.content_type as &str,
            meta.schema_version as i32,
            &meta.retention_class as &str,
            meta.expires_at as Option<DateTime<Utc>>
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("recording an artifact on run {run_id} failed: {e}"))?;
        Ok(())
    }

    /// The live artifacts of one run, newest first — tombstoned rows never
    /// list (ADR-0027 §2).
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
                sha256: row.sha256,
                content_type: row.content_type,
                schema_version: row.schema_version,
                retention_class: row.retention_class,
                expires_at: row.expires_at,
                created_at: row.created_at,
            })
            .collect())
    }

    /// One artifact of one run for the guarded read (ADR-0027 §3): the
    /// `(artifact_id, run_id)` pair is the lookup, so an id belonging to
    /// another run answers `None` exactly like an unknown id — no
    /// cross-run existence oracle. The tombstone marker rides the result.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn artifact(
        &self,
        run_id: Uuid,
        artifact_id: Uuid,
    ) -> SharedResult<Option<ArtifactLookup>> {
        let row = sqlx::query_file!(
            "queries/artifact_get.sql",
            artifact_id as Uuid,
            run_id as Uuid
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("reading the artifact {artifact_id} of run {run_id} failed: {e}"))?;
        Ok(row.map(|row| ArtifactLookup {
            deleted_at: row.deleted_at,
            record: ArtifactRecord {
                id: row.id,
                run_id: row.run_id,
                kind: row.kind,
                uri: row.uri,
                size_bytes: row.size_bytes,
                sha256: row.sha256,
                content_type: row.content_type,
                schema_version: row.schema_version,
                retention_class: row.retention_class,
                expires_at: row.expires_at,
                created_at: row.created_at,
            },
        }))
    }

    /// Tombstones one bounded batch of expired, live artifacts of terminal
    /// runs (ADR-0027 §4, step 1) — first-writer-wins across concurrent
    /// sweepers: the returned rows are the ones THIS caller tombstoned.
    /// Legacy rows (NULL `expires_at`) are never selected.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn retention_tombstone(
        &self,
        class: &str,
        limit: i64,
        now: DateTime<Utc>,
    ) -> SharedResult<Vec<TombstonedArtifact>> {
        let rows = sqlx::query_file!(
            "queries/retention_tombstone.sql",
            now as DateTime<Utc>,
            class as &str,
            limit as i64
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("tombstoning the expired `{class}` artifacts failed: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| TombstonedArtifact {
                id: row.id,
                uri: row.uri,
            })
            .collect())
    }

    /// Every tombstoned artifact, oldest first, one bounded batch — the
    /// object-delete step's working set (ADR-0027 §4, step 2): the delete
    /// is idempotent, so a crashed pass's keys are simply re-deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn retention_tombstoned(&self, limit: i64) -> SharedResult<Vec<TombstonedArtifact>> {
        let rows = sqlx::query_file!("queries/retention_tombstoned.sql", limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("listing the tombstoned artifacts failed: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|row| TombstonedArtifact {
                id: row.id,
                uri: row.uri,
            })
            .collect())
    }

    /// Hard-deletes the tombstone rows whose 410 grace has elapsed
    /// (ADR-0027 §4, step 3); the count of removed rows comes back.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails.
    pub async fn retention_hard_delete(
        &self,
        cutoff: DateTime<Utc>,
        limit: i64,
    ) -> SharedResult<u64> {
        let deleted = sqlx::query_file!(
            "queries/retention_hard_delete.sql",
            cutoff as DateTime<Utc>,
            limit as i64
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("hard-deleting the expired tombstones failed: {e}"))?;
        Ok(deleted.rows_affected())
    }

    /// Which of the listed object keys still have a row — live or
    /// tombstoned, a row is a reference either way (the orphan pass's
    /// membership check, ADR-0027 §4).
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn retention_uris_present(&self, uris: &[String]) -> SharedResult<Vec<String>> {
        let rows = sqlx::query_file!(
            "queries/retention_uris_present.sql",
            uris.to_vec() as Vec<String>
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("checking the artifact references failed: {e}"))?;
        Ok(rows.into_iter().map(|row| row.uri).collect())
    }

    /// One bounded batch of the run-event row purge (ADR-0027 §6): events
    /// of runs terminal past the cutoff only — the runs rows, the
    /// artifacts, the command journals and the per-run counters are never
    /// touched. The deleted row count comes back.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails.
    pub async fn retention_purge_run_events(
        &self,
        cutoff: DateTime<Utc>,
        limit: i64,
    ) -> SharedResult<u64> {
        let deleted = sqlx::query_file!(
            "queries/retention_purge_run_events.sql",
            cutoff as DateTime<Utc>,
            limit as i64
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("purging the run events failed: {e}"))?;
        Ok(deleted.rows_affected())
    }

    /// Resolves the owners of one resource kind and id, for the guard's
    /// attribute resolver (ADR-0012): `LauncherRun::<id>` resolves to the
    /// run's owner — the launching principal — and its members — the
    /// initiator, when the run names one. A NULL initiator (a pre-column
    /// run) resolves an EMPTY member set — never an omitted attribute — so
    /// legacy runs deny exactly as before. Every other kind answers unknown.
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
        let row = sqlx::query_file!("queries/run_attributes.sql", id as Uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("resolving the attributes of run {id} failed: {e}"))?;
        Ok(row.map(|row| aioverload_iam::resource::ResourceAttributes {
            owner: vec![row.owner_id],
            members: row.initiator_id.into_iter().collect(),
        }))
    }

    /// Records one deployment at composition: the ids of what it composes,
    /// never the secret material.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn create_deployment(&self, record: &DeploymentRecord) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/deployment_create.sql",
            record.deployment_id as Uuid,
            record.run_id as Uuid,
            record.owner_id as Uuid,
            record.shape.as_str() as &str,
            record.env_id as Option<Uuid>,
            record.session_id as Option<Uuid>,
            record.agent_id as Option<Uuid>,
            record.delegation_id as Option<Uuid>
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            format!(
                "creating the deployment {} failed: {e}",
                record.deployment_id
            )
        })?;
        Ok(())
    }

    /// Loads one deployment.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails; `None` when no deployment has
    /// this id.
    pub async fn deployment(&self, deployment_id: Uuid) -> SharedResult<Option<DeploymentRecord>> {
        let row = sqlx::query_file_as!(
            DeploymentRow,
            "queries/deployment_get.sql",
            deployment_id as Uuid
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("reading the deployment {deployment_id} failed: {e}"))?;
        row.map(deployment_record).transpose()
    }

    /// The deployment a run created, when it did.
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails.
    pub async fn deployment_for_run(&self, run_id: Uuid) -> SharedResult<Option<DeploymentRecord>> {
        let row = sqlx::query_file_as!(
            DeploymentRow,
            "queries/deployment_for_run.sql",
            run_id as Uuid
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("reading the deployment of run {run_id} failed: {e}"))?;
        row.map(deployment_record).transpose()
    }
}

/// The row shape of the deployment queries, mapped to the record.
fn deployment_record(row: DeploymentRow) -> SharedResult<DeploymentRecord> {
    Ok(DeploymentRecord {
        deployment_id: row.deployment_id,
        run_id: row.run_id,
        owner_id: row.owner_id,
        shape: DeploymentShape::parse(&row.shape)?,
        env_id: row.env_id,
        session_id: row.session_id,
        agent_id: row.agent_id,
        delegation_id: row.delegation_id,
        created_at: row.created_at,
    })
}

/// The row shape of the deployment queries.
#[derive(Debug, sqlx::FromRow)]
struct DeploymentRow {
    deployment_id: Uuid,
    run_id: Uuid,
    owner_id: Uuid,
    shape: String,
    env_id: Option<Uuid>,
    session_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    delegation_id: Option<Uuid>,
    created_at: DateTime<Utc>,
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
    job_id: Option<Uuid>,
    workflow_execution_id: Option<Uuid>,
    step_execution_id: Option<Uuid>,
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
            job_id: self.job_id,
            workflow_execution_id: self.workflow_execution_id,
            step_execution_id: self.step_execution_id,
        })
    }
}

/// The row shape returned by `run_claim_expired`: the run columns plus the
/// newly assigned fencing owner and epoch.
#[derive(Debug, sqlx::FromRow)]
struct ClaimedRunRow {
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
    job_id: Option<Uuid>,
    workflow_execution_id: Option<Uuid>,
    step_execution_id: Option<Uuid>,
    owner_replica_id: Option<String>,
    fencing_epoch: i64,
}

impl ClaimedRunRow {
    fn into_claimed(self) -> SharedResult<ClaimedRun> {
        let id = self.id;
        let owner_replica_id = self
            .owner_replica_id
            .ok_or("a claimed run always carries an owner_replica_id")?;
        let record = RunRow {
            id: self.id,
            owner_id: self.owner_id,
            harness: self.harness,
            harness_kind: self.harness_kind,
            prompt: self.prompt,
            status: self.status,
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
            job_id: self.job_id,
            workflow_execution_id: self.workflow_execution_id,
            step_execution_id: self.step_execution_id,
        }
        .into_record()?;
        Ok(ClaimedRun {
            record,
            lease: RunLease {
                run_id: id,
                owner_replica_id,
                fencing_epoch: self.fencing_epoch,
            },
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
            job_id: None,
            workflow_execution_id: None,
            step_execution_id: None,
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
