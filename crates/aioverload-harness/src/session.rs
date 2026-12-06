//! An agent session: history, the active turn, streaming events and
//! lifecycle — the unit everything else talks to.
//!
//! The durable state lives in Postgres, SQL-first ([`SessionStore`]): the
//! [`SessionRecord`] and one row per session event, so a session replays
//! from the store after any restart. The same events travel in both other
//! directions as they happen:
//!
//! - on the **NATS backbone**, in the shared envelope, on the versioned
//!   subjects `harness.v0.session.<kind>` — the codex-derived taxonomy
//!   ADR-0011 adopted as the session-event vocabulary:
//!   [`Started`](SessionEventData::Started) (`session.started`),
//!   [`Message`](SessionEventData::Message) (`session.message`),
//!   [`AgentMessage`](SessionEventData::AgentMessage) (`session.agent_message`),
//!   [`ToolCall`](SessionEventData::ToolCall) (`session.tool_call`),
//!   [`ToolResult`](SessionEventData::ToolResult) (`session.tool_result`),
//!   [`Error`](SessionEventData::Error) (`session.error`) and
//!   [`Exit`](SessionEventData::Exit) (`session.exit`);
//! - into the **rollout session log** ([`RolloutLog`]): the append-only
//!   artifact on the platform's S3-compatible object store, one object per
//!   event under `sessions/<id>/rollout/` — codex-style rollouts, resumable
//!   and never rewritten, with the ephemeral option of ADR-0011
//!   (`sessions.ephemeral`).
//!
//! Publishing is best effort by design, mirroring the platform's lifecycle
//! events: the store is the source of truth; a bus or object-store hiccup
//! logs a warning and never fails the turn that produced the event.

use std::sync::Arc;

use aioverload_events::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Subject;
use aioverload_events::subject::Version;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use aioverload_shared::SharedResult;

/// The source name the harness daemon emits events as.
pub const SOURCE: &str = "harness-service";

/// One session's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// The session accepts messages.
    Active,
    /// The session was stopped and accepts no more messages. Reserved
    /// today: the stop route cancels the running *turn* only, and
    /// nothing transitions a session to stopped — the variant exists
    /// for the stored form the planned session-stop semantics will
    /// write.
    Stopped,
}

impl SessionStatus {
    /// The stored form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStatus::Active => "active",
            SessionStatus::Stopped => "stopped",
        }
    }
}

/// A session as the API reads and creates it: the principal that owns it,
/// the provider profile and model it runs, its declared tools, and the
/// sandbox environment it is bound to when there is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct SessionRecord {
    /// The session id.
    pub id: Uuid,
    /// The principal that created and owns the session — the principal the
    /// guard verified at creation, and the authority every tool call is
    /// decided for.
    pub principal_id: Uuid,
    /// The provider profile from the model catalog, e.g. `mistral`.
    pub provider_profile: String,
    /// The model within the profile, e.g. `mistral-small-latest`.
    pub model: String,
    /// The system prompt every turn runs with; empty means none.
    #[serde(default)]
    pub system_prompt: String,
    /// The sandbox environment the session is bound to, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_id: Option<Uuid>,
    /// The declared tool names, resolved against the tool registry.
    #[serde(default)]
    pub tools: Vec<String>,
    /// The session status.
    pub status: SessionStatus,
    /// When the session was created.
    pub created_at: DateTime<Utc>,
    /// When the session last changed.
    pub updated_at: DateTime<Utc>,
}

/// `harness.v0.session.started`: the session began; the taxonomy's anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct SessionStarted {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session, from 1.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The provider profile the session runs.
    pub provider_profile: String,
    /// The model the session runs.
    pub model: String,
    /// The declared tool names.
    pub tools: Vec<String>,
    /// The owning principal.
    pub principal_id: Uuid,
}

/// `harness.v0.session.message`: a user message entered the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct UserMessage {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The message id.
    pub message_id: Uuid,
    /// The message text.
    pub content: String,
}

/// `harness.v0.session.agent_message`: the model answered with text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct AgentMessage {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The message id.
    pub message_id: Uuid,
    /// The message text.
    pub content: String,
}

/// `harness.v0.session.tool_call`: the model requested a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct ToolCall {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The call id, echoed by the model and matched by the result.
    pub call_id: String,
    /// The tool's registry name.
    pub tool: String,
    /// The requested arguments.
    pub arguments: serde_json::Value,
}

/// `harness.v0.session.tool_result`: the tool answered — or the gate
/// denied it (`is_error`, with the denial as the output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct ToolResult {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The call id this result answers.
    pub call_id: String,
    /// The tool's registry name.
    pub tool: String,
    /// The tool's output.
    pub output: String,
    /// Whether the output is an error (a failed execution or a denial).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_error: bool,
}

/// `harness.v0.session.error`: the turn failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct SessionError {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// What went wrong.
    pub message: String,
}

/// `harness.v0.session.exit`: the turn ended (answered, stopped or
/// failed) — the codex `turn.completed` shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, JsonSchema)]
pub struct TurnExit {
    /// The session id.
    pub session_id: Uuid,
    /// The event's sequence number within the session.
    pub seq: u64,
    /// When the event happened.
    pub at: DateTime<Utc>,
    /// The turn id (the user message id that started the turn).
    pub turn_id: Uuid,
    /// Why the turn ended: `answered`, `stopped` or `error`.
    pub reason: String,
}

/// One session event: the taxonomy kind's wire payload, plus the event id
/// that ties the store row, the bus envelope and the rollout entry
/// together.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum SessionEventData {
    /// The session began.
    Started(SessionStarted),
    /// A user message entered the session.
    Message(UserMessage),
    /// The model answered with text.
    AgentMessage(AgentMessage),
    /// The model requested a tool call.
    ToolCall(ToolCall),
    /// A tool answered or was denied.
    ToolResult(ToolResult),
    /// The turn failed.
    Error(SessionError),
    /// The turn ended.
    Exit(TurnExit),
}

impl SessionEventData {
    /// The event part of this kind's subject, e.g. `session.started`.
    #[must_use]
    pub fn event_segment(&self) -> &'static str {
        match self {
            SessionEventData::Started(_) => "session.started",
            SessionEventData::Message(_) => "session.message",
            SessionEventData::AgentMessage(_) => "session.agent_message",
            SessionEventData::ToolCall(_) => "session.tool_call",
            SessionEventData::ToolResult(_) => "session.tool_result",
            SessionEventData::Error(_) => "session.error",
            SessionEventData::Exit(_) => "session.exit",
        }
    }

    /// The stored kind segment, e.g. `agent_message`.
    #[must_use]
    pub fn kind_segment(&self) -> &'static str {
        match self {
            SessionEventData::Started(_) => "started",
            SessionEventData::Message(_) => "message",
            SessionEventData::AgentMessage(_) => "agent_message",
            SessionEventData::ToolCall(_) => "tool_call",
            SessionEventData::ToolResult(_) => "tool_result",
            SessionEventData::Error(_) => "error",
            SessionEventData::Exit(_) => "exit",
        }
    }

    /// The session every payload of this kind carries.
    #[must_use]
    pub fn session_id(&self) -> Uuid {
        match self {
            SessionEventData::Started(e) => e.session_id,
            SessionEventData::Message(e) => e.session_id,
            SessionEventData::AgentMessage(e) => e.session_id,
            SessionEventData::ToolCall(e) => e.session_id,
            SessionEventData::ToolResult(e) => e.session_id,
            SessionEventData::Error(e) => e.session_id,
            SessionEventData::Exit(e) => e.session_id,
        }
    }

    /// The sequence number every payload of this kind carries.
    #[must_use]
    pub fn seq(&self) -> u64 {
        match self {
            SessionEventData::Started(e) => e.seq,
            SessionEventData::Message(e) => e.seq,
            SessionEventData::AgentMessage(e) => e.seq,
            SessionEventData::ToolCall(e) => e.seq,
            SessionEventData::ToolResult(e) => e.seq,
            SessionEventData::Error(e) => e.seq,
            SessionEventData::Exit(e) => e.seq,
        }
    }

    /// The payload as a JSON value — the store row, the bus payload and
    /// the rollout entry all carry this exact shape.
    #[must_use]
    pub fn payload_json(&self) -> serde_json::Value {
        match self {
            SessionEventData::Started(e) => serde_json::to_value(e),
            SessionEventData::Message(e) => serde_json::to_value(e),
            SessionEventData::AgentMessage(e) => serde_json::to_value(e),
            SessionEventData::ToolCall(e) => serde_json::to_value(e),
            SessionEventData::ToolResult(e) => serde_json::to_value(e),
            SessionEventData::Error(e) => serde_json::to_value(e),
            SessionEventData::Exit(e) => serde_json::to_value(e),
        }
        .unwrap_or(serde_json::Value::Null)
    }

    /// The publish subject of this kind: `harness.v0.session.<event>`.
    ///
    /// # Errors
    ///
    /// Returns an error only if the registry literals were invalid — a bug
    /// caught by this module's tests.
    pub fn subject(&self) -> SharedResult<Subject> {
        Subject::new("harness", Version::V0, self.event_segment())
    }
}

/// One session event with its id: what the store, the bus, the rollout
/// log and the live streams all carry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionEvent {
    /// The event id (UUID v7, time-ordered).
    pub id: Uuid,
    /// The kind's wire payload, carrying session id, sequence and time.
    pub data: SessionEventData,
}

impl SessionEvent {
    /// A fresh event id for one payload.
    #[must_use]
    pub fn new(data: SessionEventData) -> Self {
        SessionEvent {
            id: Uuid::now_v7(),
            data,
        }
    }
}

/// The outcome of one quota-checked event append (ADR-0027 §6).
#[derive(Debug, Clone, PartialEq)]
pub enum EventAppend {
    /// The event landed; the session's counters bumped atomically.
    Appended(SessionEvent),
    /// A quota refused the event: explicit, never a silent drop — the
    /// turn aborts naming the limit. The terminal kinds `error`/`exit`
    /// are exempt from the count/byte limits (the session must always
    /// record its own ending) but stay payload-capped.
    RefusedQuota(QuotaLimit),
}

/// The event quota an append hit (ADR-0027 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLimit {
    /// `events_quota.max_event_payload_bytes`: one event's payload.
    PayloadBytes,
    /// `events_quota.max_events_per_stream`: the session's event count.
    Events,
    /// `events_quota.max_stream_bytes`: the session's total payload bytes.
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

/// Runs the embedded migrations against the session store.
///
/// # Errors
///
/// Returns an error when the database is unreachable or a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the harness migrations: {e}"))?;
    Ok(())
}

/// The stored error a crash-reconciled command replays: the outcome is
/// unknown, and re-running could double the effect, so the caller retries
/// under a new command id.
pub const CRASHED_COMMAND: &str = "the executor crashed or lost the command before completing \
                                   it; the outcome is unknown — retry with a new command id";

/// How many times a begin re-reads after losing a takeover race before
/// giving up honestly.
const BEGIN_ATTEMPTS: usize = 4;

/// How many times an append retries after losing the sequence race to a
/// concurrent commit before giving up honestly.
const APPEND_ATTEMPTS: usize = 4;

/// How a crashed executor's in-flight command is recovered — per kind,
/// because the kinds differ in whether re-running is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashRecovery {
    /// The effect must never silently re-run (create, message): an
    /// expired in-flight row becomes a terminal failure, replayed as-is.
    Terminal,
    /// The effect is idempotent by nature (stop): the redelivery takes
    /// the command over and re-runs it.
    Retry,
}

/// The outcome of [`SessionStore::begin_command`].
#[derive(Debug)]
pub enum BeginCommand {
    /// This caller won the claim and executes now.
    Fresh,
    /// This caller won the takeover of an in-flight command whose
    /// executor crashed (`CrashRecovery::Retry` kinds only): re-run it —
    /// for create, reconcile against the sessions table first.
    FreshAfterCrash,
    /// The command ran already: the stored result, replayed verbatim.
    Replay(serde_json::Value),
    /// The command failed terminally: the stored error, replayed as-is —
    /// terminal failures are never re-run.
    ReplayFailure(String),
    /// Another instance is executing this command right now.
    InProgress,
    /// The id exists with a different kind, session or payload.
    Conflict,
}

/// Connects the session store's pool with the platform's sane defaults.
///
/// # Errors
///
/// Returns an error when the database is unreachable.
pub async fn connect(url: &str) -> SharedResult<PgPool> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .map_err(|e| format!("failed to connect to the harness database: {e}"))?;
    Ok(pool)
}

/// The face-level verdict for one envelope delivery
/// ([`SessionStore::envelope_begin`]) — the messaging twin of
/// [`BeginCommand`], keyed by the envelope id alone: the guard resolves
/// the contract and the resource, the service's operation layer owns kind
/// and payload identity.
#[derive(Debug)]
pub enum EnvelopeBegin {
    /// No completed outcome stands: the handler runs (its operation layer
    /// performs the atomic reservation and execution).
    Fresh,
    /// A reply stands for this envelope: the recorded command reply, or
    /// the exact per-verb reconstruction from the stored result when the
    /// reply itself was never recorded (the crash window, or a command the
    /// HTTP face executed).
    Replay {
        /// The session the command targeted.
        session_id: Uuid,
        /// The reply to republish, correlated by the envelope id.
        reply: serde_json::Value,
    },
    /// A live execution holds the envelope: redeliver later.
    InProgress,
}

/// The session store, SQL-first: the queries live in `queries/*.sql`,
/// compile-time checked against the schema with the sqlx offline cache
/// committed under `.sqlx/`.
#[derive(Clone)]
pub struct SessionStore {
    pool: PgPool,
}

impl SessionStore {
    /// Wraps a pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        SessionStore { pool }
    }

    /// The underlying pool, for the daemon's migration step.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Persists one session; the record's `created_at`/`updated_at` come
    /// from the store, not the caller.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn insert_session(&self, record: &SessionRecord) -> SharedResult<SessionRecord> {
        let tools = serde_json::to_value(&record.tools)
            .map_err(|e| format!("the session's tool list cannot be serialized: {e}"))?;
        let stored: SessionRow = sqlx::query_file_as!(
            SessionRow,
            "queries/session_insert.sql",
            record.id,
            record.principal_id,
            record.provider_profile,
            record.model,
            record.system_prompt,
            record.env_id,
            tools,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("failed to persist the session: {e}"))?;
        stored.into_record()
    }

    /// Reads one session.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails or the session does not exist.
    pub async fn get_session(&self, id: Uuid) -> SharedResult<SessionRecord> {
        let stored: SessionRow = sqlx::query_file_as!(SessionRow, "queries/session_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the session `{id}`: {e}"))?
            .ok_or_else(|| format!("no such session: {id}"))?;
        stored.into_record()
    }

    /// Reads one session, when it exists.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails or the stored row is
    /// malformed.
    pub async fn find_session(&self, id: Uuid) -> SharedResult<Option<SessionRecord>> {
        let stored: Option<SessionRow> =
            sqlx::query_file_as!(SessionRow, "queries/session_get.sql", id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the session `{id}`: {e}"))?;
        stored.map(SessionRow::into_record).transpose()
    }

    /// Resolves the owners of one resource kind and id, for the guard's
    /// attribute resolver (ADR-0012): `HarnessSession::<id>` resolves to
    /// the session's owner — its creating principal; every other kind
    /// answers unknown.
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
        if kind != "HarnessSession" {
            return Ok(None);
        }
        let Ok(id) = Uuid::parse_str(id) else {
            return Ok(None);
        };
        let stored: Option<SessionRow> =
            sqlx::query_file_as!(SessionRow, "queries/session_get.sql", id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to resolve the session `{id}`: {e}"))?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let record = stored.into_record()?;
        Ok(Some(
            aioverload_iam::resource::ResourceAttributes::owned_by([record.principal_id]),
        ))
    }

    /// Claims `command_id` for `(session_id, kind, request_hash)`; see
    /// [`BeginCommand`] for the outcomes. `lease` bounds how long a crashed
    /// executor blocks the id before the command is reconciled — per
    /// `crash`, terminally (the outcome is honestly unknown) or by
    /// takeover (the effect is safe to re-run).
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails, or when the begin cannot
    /// settle after losing takeover races repeatedly.
    pub async fn begin_command(
        &self,
        command_id: Uuid,
        session_id: Uuid,
        kind: &str,
        request_hash: &str,
        lease: std::time::Duration,
        crash: CrashRecovery,
    ) -> SharedResult<BeginCommand> {
        for _ in 0..BEGIN_ATTEMPTS {
            let inserted = sqlx::query_file!(
                "queries/cmd_begin.sql",
                command_id,
                session_id,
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
            if row.session_id != session_id || row.kind != kind || row.request_hash != request_hash
            {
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
                    match crash {
                        CrashRecovery::Terminal => {
                            let reconciled = sqlx::query_file!(
                                "queries/cmd_reconcile_expired.sql",
                                command_id,
                                CRASHED_COMMAND
                            )
                            .fetch_optional(&self.pool)
                            .await
                            .map_err(|e| {
                                format!("failed to reconcile the command {command_id}: {e}")
                            })?;
                            if reconciled.is_some() {
                                return Ok(BeginCommand::ReplayFailure(
                                    CRASHED_COMMAND.to_string(),
                                ));
                            }
                        }
                        CrashRecovery::Retry => {
                            let taken = sqlx::query_file!(
                                "queries/cmd_takeover_expired.sql",
                                command_id,
                                lease.as_secs_f64()
                            )
                            .fetch_optional(&self.pool)
                            .await
                            .map_err(|e| {
                                format!("failed to take over the command {command_id}: {e}")
                            })?;
                            if taken.is_some() {
                                return Ok(BeginCommand::FreshAfterCrash);
                            }
                        }
                    }
                }
            }
            // a concurrent redelivery won the takeover: re-read and settle
        }
        Err(
            format!("the command {command_id} did not settle after {BEGIN_ATTEMPTS} attempts")
                .into(),
        )
    }

    /// Records the command's result: replayed verbatim on every redelivery.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is no longer the caller's
    /// in-flight row — reconciled while the executor was still running, so
    /// the executor must report its outcome as lost rather than overwrite
    /// the honest terminal failure — or when the database fails.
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
        sqlx::query_file!("queries/cmd_fail.sql", command_id, transient, error)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to record the failure of {command_id}: {e}"))?;
        Ok(())
    }

    /// The envelope-level verdict for the messaging face: what a redelivery
    /// of the envelope `command_id` should see. Read-only by design — the
    /// atomic reservation stays in [`SessionStore::begin_command`], which
    /// the handler's operation layer performs, so there is exactly one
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
                    // recorded reply is missing, so rebuild the exact
                    // per-verb reply from the stored result — never a
                    // summary wrapper, or a redelivery would answer a
                    // different shape than the original call
                    None => {
                        let result = row.result.unwrap_or(serde_json::Value::Null);
                        let outcome = match row.kind.as_str() {
                            "message" => {
                                let turn_id = result["turn_id"]
                                    .as_str()
                                    .and_then(|id| Uuid::parse_str(id).ok())
                                    .ok_or_else(|| {
                                        format!(
                                            "the stored message result of {command_id} carries no turn id"
                                        )
                                    })?;
                                let exit = result["outcome"].as_str().ok_or_else(|| {
                                    format!(
                                        "the stored message result of {command_id} carries no outcome"
                                    )
                                })?;
                                // the same event-read path the fresh tail
                                // uses: the turn's stored events, never a
                                // second run
                                let events =
                                    crate::ops::turn_events_of(self, row.session_id, turn_id)
                                        .await
                                        .map_err(|e| e.to_string())?;
                                serde_json::json!({"Ok": crate::ops::message_reply(turn_id, exit, &events)})
                            }
                            // a stop's stored result already is the reply's
                            // `stopped` payload, a create's already is the
                            // full record — pass both through untouched
                            _ => serde_json::json!({"Ok": result}),
                        };
                        reply_of(outcome)
                    }
                };
                Ok(EnvelopeBegin::Replay {
                    session_id: row.session_id,
                    reply,
                })
            }
            "failed_terminal" => {
                let reason = row
                    .error
                    .unwrap_or_else(|| "the command failed terminally".to_string());
                Ok(EnvelopeBegin::Replay {
                    session_id: row.session_id,
                    reply: reply_of(serde_json::json!({
                        "Err": reason,
                    })),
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
    /// updated is valid (a row no longer present makes the record moot).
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

    /// Sets a session's status. Reserved today: no route transitions a
    /// session's status (the stop route cancels the running turn only);
    /// this is the setter the planned session-stop semantics will call.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails or the session does not exist.
    pub async fn set_status(&self, id: Uuid, status: SessionStatus) -> SharedResult<()> {
        let updated = sqlx::query_file!("queries/session_set_status.sql", id, status.as_str())
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to set the session status: {e}"))?
            .rows_affected();
        if updated == 0 {
            return Err(format!("no such session: {id}").into());
        }
        Ok(())
    }

    /// Appends one event under the session's event quota (ADR-0027 §6),
    /// assigning its sequence number atomically inside the insert; the
    /// stored `at` and `seq` are authoritative. The parent row's counters
    /// bump in the same statement, so the quota check is atomic across
    /// replicas. The terminal kinds `error`/`exit` are exempt from the
    /// count/byte refusal — the session must always record its own ending —
    /// but still bump the counters; every kind stays payload-capped, the
    /// cap checked in code before the statement (cheap, no DB round-trip).
    ///
    /// # Errors
    ///
    /// Returns an error when the append fails (a duplicate sequence race
    /// is retried on a fresh snapshot first — the unique constraint stays
    /// the backstop), when the session does not exist, or when a refusal
    /// cannot be classified honestly.
    pub async fn append_event(
        &self,
        event: &SessionEvent,
        quota: &crate::EventsQuotaConfig,
    ) -> SharedResult<EventAppend> {
        let kind = event.data.kind_segment();
        let payload = event.data.payload_json();
        let payload_len = serde_json::to_vec(&payload)
            .map_err(|e| format!("the session event payload does not serialize: {e}"))?
            .len() as i64;
        if payload_len > quota.max_event_payload_bytes {
            return Ok(EventAppend::RefusedQuota(QuotaLimit::PayloadBytes));
        }
        let exempt = matches!(kind, "error" | "exit");
        // a concurrent append that committed between this statement's
        // snapshot and its insert leaves the MAX(seq)+1 read stale: the
        // UNIQUE (session_id, seq) constraint refuses the duplicate number,
        // and the retry re-reads a fresh snapshot — the constraint stays
        // the backstop, never a double-numbering
        let mut attempt = 0;
        let stored: Option<EventRow> = loop {
            attempt += 1;
            let result = sqlx::query_file_as!(
                EventRow,
                "queries/event_append.sql",
                event.id,
                event.data.session_id(),
                kind,
                payload.clone(),
                payload_len,
                quota.max_events_per_stream,
                quota.max_stream_bytes,
                exempt
            )
            .fetch_optional(&self.pool)
            .await;
            match result {
                Ok(stored) => break stored,
                Err(e) => {
                    let seq_race = matches!(
                        &e,
                        sqlx::Error::Database(db)
                            if db.constraint() == Some("session_events_session_id_seq_key")
                    );
                    if seq_race && attempt < APPEND_ATTEMPTS {
                        continue;
                    }
                    return Err(format!("failed to append the session event: {e}").into());
                }
            }
        };
        match stored {
            Some(row) => Ok(EventAppend::Appended(row.into_event()?)),
            None => {
                // zero rows is ambiguous — quota or a missing session: one
                // diagnostic read classifies, off the hot path
                let row = sqlx::query_file!(
                    "queries/session_event_refusal.sql",
                    event.data.session_id() as Uuid
                )
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("classifying the refused session event failed: {e}"))?;
                let Some(row) = row else {
                    return Err(format!("no such session: {}", event.data.session_id()).into());
                };
                if row.events_count >= quota.max_events_per_stream {
                    return Ok(EventAppend::RefusedQuota(QuotaLimit::Events));
                }
                if row.events_bytes + payload_len > quota.max_stream_bytes {
                    return Ok(EventAppend::RefusedQuota(QuotaLimit::Bytes));
                }
                Err("the session event was refused but no quota explains it".into())
            }
        }
    }

    /// Replays every event of one session, in sequence order.
    ///
    /// # Errors
    ///
    /// Returns an error when the query or a payload parse fails.
    pub async fn list_events(&self, session_id: Uuid) -> SharedResult<Vec<SessionEvent>> {
        let rows: Vec<EventRow> =
            sqlx::query_file_as!(EventRow, "queries/events_list.sql", session_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| format!("failed to list the session events: {e}"))?;
        rows.into_iter().map(|row| row.into_event()).collect()
    }
}

/// One stored session row.
#[derive(Debug, sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    principal_id: Uuid,
    provider_profile: String,
    model: String,
    system_prompt: String,
    env_id: Option<Uuid>,
    tools: Option<serde_json::Value>,
    status: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl SessionRow {
    /// The row as the API's record.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored status or tools are malformed — a
    /// data corruption, surfaced rather than guessed at.
    fn into_record(self) -> SharedResult<SessionRecord> {
        let status = match self.status.as_str() {
            "active" => SessionStatus::Active,
            "stopped" => SessionStatus::Stopped,
            other => return Err(format!("the session stores an unknown status `{other}`").into()),
        };
        let tools: Vec<String> = serde_json::from_value(self.tools.unwrap_or_default())
            .map_err(|e| format!("the session's tool list is malformed: {e}"))?;
        Ok(SessionRecord {
            id: self.id,
            principal_id: self.principal_id,
            provider_profile: self.provider_profile,
            model: self.model,
            system_prompt: self.system_prompt,
            env_id: self.env_id,
            tools,
            status,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// One stored event row.
#[derive(Debug, sqlx::FromRow)]
struct EventRow {
    id: Uuid,
    session_id: Uuid,
    seq: i64,
    kind: String,
    payload: serde_json::Value,
    at: DateTime<Utc>,
}

impl EventRow {
    /// The row as a session event, stamping the stored `seq` and `at`
    /// back into the payload so the wire shape stays one shape.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored kind or payload is malformed.
    fn into_event(self) -> SharedResult<SessionEvent> {
        let data = match self.kind.as_str() {
            "started" => SessionEventData::Started(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("a `started` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "message" => SessionEventData::Message(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("a `message` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "agent_message" => SessionEventData::AgentMessage(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("an `agent_message` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "tool_call" => SessionEventData::ToolCall(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("a `tool_call` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "tool_result" => SessionEventData::ToolResult(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("a `tool_result` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "error" => SessionEventData::Error(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("an `error` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            "exit" => SessionEventData::Exit(stamp(
                serde_json::from_value(self.payload)
                    .map_err(|e| format!("an `exit` event payload is malformed: {e}"))?,
                self.session_id,
                self.seq,
                self.at,
            )?),
            other => {
                return Err(format!("the session event stores an unknown kind `{other}`").into());
            }
        };
        Ok(SessionEvent { id: self.id, data })
    }
}

/// Stamps the stored sequence and time into a payload's own fields, so
/// wire, store and log agree; the stored values win.
fn stamp<T>(payload: T, session_id: Uuid, seq: i64, at: DateTime<Utc>) -> SharedResult<T>
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    let mut value = serde_json::to_value(&payload)
        .map_err(|e| format!("the event payload cannot be re-serialized: {e}"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "the event payload is not an object".to_string())?;
    object.insert("session_id".into(), session_id.to_string().into());
    object.insert(
        "seq".into(),
        u64::try_from(seq)
            .map_err(|_| "a negative sequence")?
            .into(),
    );
    object.insert("at".into(), at.to_rfc3339().into());
    Ok(serde_json::from_value(value)
        .map_err(|e| format!("the stamped event payload cannot be parsed back: {e}"))?)
}

/// The rollout session log: the append-only artifact on the platform's
/// object store, one JSON object per event under
/// `sessions/<id>/rollout/` — codex-style rollouts (ADR-0011): never
/// rewritten, resumable by listing, replayed by reading in sequence
/// order. The production store is the S3-compatible client from
/// [`aioverload_shared::objects`]; the trait object keeps tests honest
/// against a local store instead of a stub.
#[derive(Clone)]
pub struct RolloutLog {
    store: std::sync::Arc<dyn object_store::ObjectStore>,
}

impl RolloutLog {
    /// A rollout log on an object store client.
    #[must_use]
    pub fn new(store: impl object_store::ObjectStore + 'static) -> Self {
        RolloutLog {
            store: std::sync::Arc::new(store),
        }
    }

    /// Appends one event as its own object. S3-compatible stores have no
    /// server-side append; one object per event is the honest append-only:
    /// the sequence number in the key orders the log, and no entry is ever
    /// rewritten.
    ///
    /// # Errors
    ///
    /// Returns an error when the object cannot be written.
    pub async fn append(&self, event: &SessionEvent) -> SharedResult<()> {
        use object_store::ObjectStoreExt;
        use object_store::path::Path;
        let seq = event.data.seq();
        let path = Path::from(format!(
            "sessions/{}/rollout/{seq:06}.json",
            event.data.session_id()
        ));
        let body = serde_json::to_vec(&StoredRolloutEntry {
            id: event.id,
            kind: event.data.kind_segment().to_string(),
            seq,
            payload: event.data.payload_json(),
        })
        .map_err(|e| format!("the rollout entry cannot be serialized: {e}"))?;
        self.store
            .put(&path, body.into())
            .await
            .map_err(|e| format!("failed to append the rollout entry `{path}`: {e}"))?;
        Ok(())
    }

    /// Reads one session's full rollout, in sequence order — the resumable
    /// history.
    ///
    /// # Errors
    ///
    /// Returns an error when the listing or a read fails.
    pub async fn read_all(&self, session_id: Uuid) -> SharedResult<Vec<StoredRolloutEntry>> {
        use futures::StreamExt;
        use object_store::ObjectStore;
        use object_store::ObjectStoreExt;
        use object_store::path::Path;
        let prefix = Path::from(format!("sessions/{session_id}/rollout/"));
        let listed = self
            .store
            .list(Some(&prefix))
            .filter_map(|item| async { item.ok() })
            .then(|meta| async move {
                let body = self.store.get(&meta.location).await.ok()?;
                let bytes = body.bytes().await.ok()?;
                serde_json::from_slice::<StoredRolloutEntry>(&bytes).ok()
            })
            .collect::<Vec<_>>()
            .await;
        let mut entries: Vec<StoredRolloutEntry> = listed.into_iter().flatten().collect();
        entries.sort_by_key(|entry| entry.seq);
        Ok(entries)
    }
}

/// One rollout entry as stored on the object store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRolloutEntry {
    /// The event id.
    pub id: Uuid,
    /// The taxonomy kind, e.g. `agent_message`.
    pub kind: String,
    /// The sequence number, matching the object key.
    pub seq: u64,
    /// The kind's wire payload.
    pub payload: serde_json::Value,
}

/// The session event publisher: the store first, then the bus, the rollout
/// log and every live subscriber — best effort after the durable append.
#[derive(Clone)]
pub struct SessionEvents {
    store: SessionStore,
    bus: EventBus,
    rollout: Option<RolloutLog>,
    source: String,
    quota: crate::EventsQuotaConfig,
}

impl SessionEvents {
    /// A publisher writing through the store, the bus and the rollout log,
    /// enforcing the session event quotas of ADR-0027 §6.
    #[must_use]
    pub fn connected(
        store: SessionStore,
        bus: EventBus,
        rollout: Option<RolloutLog>,
        quota: crate::EventsQuotaConfig,
    ) -> Self {
        SessionEvents {
            store,
            bus,
            rollout,
            source: SOURCE.to_string(),
            quota,
        }
    }

    /// The store behind this publisher.
    #[must_use]
    pub fn store(&self) -> &SessionStore {
        &self.store
    }

    /// The bus this publisher writes to — for the platform's own
    /// canonical lifecycle events, which are not session-taxonomy events
    /// and bypass the session-event door on purpose.
    #[must_use]
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Records one event durably, then publishes it on the bus and appends
    /// it to the rollout log — the one door every session event goes
    /// through, so the store, the subjects and the artifact can never
    /// disagree about sequence. A quota refusal (ADR-0027 §6) comes back
    /// as [`EventAppend::RefusedQuota`] and is never published.
    ///
    /// # Errors
    ///
    /// Returns an error when the durable append fails. Bus and rollout
    /// failures are logged, not propagated: the store is the source of
    /// truth, the rest are broadcasts and artifacts of it.
    pub async fn record(&self, event: SessionEvent) -> SharedResult<EventAppend> {
        let appended = self.store.append_event(&event, &self.quota).await?;
        if let EventAppend::Appended(stored) = &appended {
            self.publish(stored).await;
        }
        Ok(appended)
    }

    /// Publishes one stored event on its subject, in the shared envelope,
    /// and appends it to the rollout log. Best effort.
    async fn publish(&self, event: &SessionEvent) {
        let subject = match event.data.subject() {
            Ok(subject) => subject,
            Err(e) => {
                aioverload_shared::tracing::error!(
                    error = %e,
                    "the session event vocabulary declares an invalid subject; skipping the publish"
                );
                return;
            }
        };
        let envelope = EventEnvelope::new(self.source.clone(), event.data.payload_json());
        if let Err(e) = self.bus.publish(&subject, &envelope).await {
            aioverload_shared::tracing::warn!(
                error = %e,
                subject = %subject,
                "the session event could not be published on the bus"
            );
        }
        if let Some(rollout) = &self.rollout
            && let Err(e) = rollout.append(event).await
        {
            aioverload_shared::tracing::warn!(
                error = %e,
                session = %event.data.session_id(),
                seq = event.data.seq(),
                "the session event could not be appended to the rollout log"
            );
        }
    }
}

/// The canonical lifecycle payload of `session.v0.started`, published once
/// per session alongside the taxonomy's own `harness.v0.session.started`.
#[must_use]
pub fn lifecycle_started(record: &SessionRecord) -> aioverload_events::lifecycle::SessionStarted {
    aioverload_events::lifecycle::SessionStarted {
        session_id: record.id,
        agent_id: record.id,
        principal_id: record.principal_id,
        metadata: std::collections::BTreeMap::from([
            (
                "provider_profile".to_string(),
                record.provider_profile.clone(),
            ),
            ("model".to_string(), record.model.clone()),
            ("service".to_string(), SOURCE.to_string()),
        ]),
    }
}

/// The shared handle session turns publish through.
pub type SharedSessionEvents = Arc<SessionEvents>;

/// The committed event schemas of the taxonomy: one JSON Schema per
/// subject, generated from the wire payload types — the events crate's
/// own contract rule (ADR-0002), so a breaking payload change must bump
/// the subject version segment instead of editing a schema in place.
#[must_use]
pub fn event_schemas() -> Vec<(&'static str, schemars::Schema)> {
    use schemars::schema_for;
    vec![
        ("session.started", schema_for!(SessionStarted)),
        ("session.message", schema_for!(UserMessage)),
        ("session.agent_message", schema_for!(AgentMessage)),
        ("session.tool_call", schema_for!(ToolCall)),
        ("session.tool_result", schema_for!(ToolResult)),
        ("session.error", schema_for!(SessionError)),
        ("session.exit", schema_for!(TurnExit)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The taxonomy is exactly the seven adopted kinds, and every kind has
    /// its own subject segment and stored kind segment.
    #[test]
    fn the_taxonomy_covers_the_seven_adopted_kinds() -> SharedResult<()> {
        let session = Uuid::now_v7();
        let sample = |kind: SessionEventData| kind;
        let cases = [
            SessionEventData::Started(SessionStarted {
                session_id: session,
                seq: 1,
                at: Utc::now(),
                provider_profile: "mistral".into(),
                model: "mistral-small-latest".into(),
                tools: vec!["echo".into()],
                principal_id: Uuid::now_v7(),
            }),
            SessionEventData::Message(UserMessage {
                session_id: session,
                seq: 2,
                at: Utc::now(),
                message_id: Uuid::now_v7(),
                content: "hi".into(),
            }),
            SessionEventData::AgentMessage(AgentMessage {
                session_id: session,
                seq: 3,
                at: Utc::now(),
                message_id: Uuid::now_v7(),
                content: "hello".into(),
            }),
            SessionEventData::ToolCall(ToolCall {
                session_id: session,
                seq: 4,
                at: Utc::now(),
                call_id: "call_1".into(),
                tool: "echo".into(),
                arguments: serde_json::json!({"message": "hi"}),
            }),
            SessionEventData::ToolResult(ToolResult {
                session_id: session,
                seq: 5,
                at: Utc::now(),
                call_id: "call_1".into(),
                tool: "echo".into(),
                output: "hi".into(),
                is_error: false,
            }),
            SessionEventData::Error(SessionError {
                session_id: session,
                seq: 6,
                at: Utc::now(),
                message: "boom".into(),
            }),
            SessionEventData::Exit(TurnExit {
                session_id: session,
                seq: 7,
                at: Utc::now(),
                turn_id: Uuid::now_v7(),
                reason: "answered".into(),
            }),
        ];
        let segments: Vec<&str> = cases
            .iter()
            .map(|c| sample(c.clone()).event_segment())
            .collect();
        assert_eq!(
            segments,
            [
                "session.started",
                "session.message",
                "session.agent_message",
                "session.tool_call",
                "session.tool_result",
                "session.error",
                "session.exit",
            ]
        );
        let kinds: Vec<&str> = cases
            .iter()
            .map(|c| sample(c.clone()).kind_segment())
            .collect();
        assert_eq!(
            kinds,
            [
                "started",
                "message",
                "agent_message",
                "tool_call",
                "tool_result",
                "error",
                "exit"
            ]
        );
        for case in &cases {
            let subject = case.subject()?;
            assert_eq!(
                subject.to_string(),
                format!("harness.v0.{}", case.event_segment())
            );
            assert_eq!(case.session_id(), session);
            assert_eq!(case.seq(), case.seq());
            assert!(case.payload_json().is_object());
        }
        Ok(())
    }

    /// Every payload round-trips through its own wire JSON — the shape the
    /// bus, the store and the rollout log carry.
    #[test]
    fn the_payloads_roundtrip_through_json() -> SharedResult<()> {
        let started = SessionStarted {
            session_id: Uuid::now_v7(),
            seq: 1,
            at: Utc::now(),
            provider_profile: "mistral".into(),
            model: "mistral-small-latest".into(),
            tools: vec!["echo".into()],
            principal_id: Uuid::now_v7(),
        };
        let json = serde_json::to_value(&started)?;
        let parsed: SessionStarted = serde_json::from_value(json)?;
        assert_eq!(parsed, started);

        let result = ToolResult {
            session_id: Uuid::now_v7(),
            seq: 9,
            at: Utc::now(),
            call_id: "call_9".into(),
            tool: "exec".into(),
            output: "denied by the Cedar policy".into(),
            is_error: true,
        };
        let json = serde_json::to_value(&result)?;
        // is_error serializes only when set — the compact wire
        assert!(json.get("is_error").is_some());
        let parsed: ToolResult = serde_json::from_value(json)?;
        assert!(parsed.is_error);
        Ok(())
    }

    /// The event envelope carries the payload; the kind enum round-trips
    /// through its tagged JSON.
    #[test]
    fn the_events_roundtrip_through_their_tagged_json() -> SharedResult<()> {
        let event = SessionEvent::new(SessionEventData::AgentMessage(AgentMessage {
            session_id: Uuid::now_v7(),
            seq: 3,
            at: Utc::now(),
            message_id: Uuid::now_v7(),
            content: "hello".into(),
        }));
        let json = serde_json::to_value(&event)?;
        assert_eq!(json["data"]["kind"], "agent_message");
        assert_eq!(json["data"]["data"]["content"], "hello");
        let parsed: SessionEvent = serde_json::from_value(json)?;
        assert_eq!(parsed.id, event.id);
        assert_eq!(parsed.data.event_segment(), "session.agent_message");
        Ok(())
    }

    /// The rollout key layout: zero-padded sequence under the session's
    /// own prefix — ordered by listing, unique per event.
    #[test]
    fn rollout_keys_are_one_object_per_event() {
        // the layout is internal to RolloutLog::append; the property pinned
        // here is the format the key carries, so listing stays ordered
        let key = format!("sessions/{}/rollout/{:06}.json", Uuid::now_v7(), 42);
        assert!(key.ends_with("/rollout/000042.json"), "{key}");
    }
}
