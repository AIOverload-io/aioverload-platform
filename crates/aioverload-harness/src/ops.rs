//! The idempotent session operations layer (ADR-0016): create, message
//! and stop, executed exactly once per caller-supplied id, durably,
//! whatever the face.
//!
//! This is the seam both faces call: the HTTP handlers today, the NATS
//! command face next (a JetStream redelivery is just another begin with
//! the same envelope id). The layer owns the begin/complete protocol
//! against the [`SessionStore`] journal; it never trusts a payload
//! identity — the ids arrive verified from the face.
//!
//! The honesty rules (the sandbox's, ADR-0016 §4):
//!
//! - **completed is terminal**: the stored result replays verbatim, the
//!   effect never re-runs — a replayed message re-streams the turn's
//!   stored events, never a second turn;
//! - **transient failures retry**: a redelivery takes the command over
//!   and re-runs it — only failures that provably had no effect (the
//!   turn's first event never landed, a stop that found nothing) are
//!   classified transient;
//! - **unknown outcomes are terminal**: a create or message lost
//!   mid-flight (crash, lease expiry) is never silently re-run —
//!   re-running could double the effect; its stored error says so, and
//!   the caller retries under a new id. A crashed *create* is the one
//!   exception with a checkable effect: the sessions table tells the
//!   truth, so the redelivery adopts the row the crashed creator wrote
//!   (or creates it when absent);
//! - **stop is idempotent by nature**: re-stopping never doubles an
//!   effect, so a crashed stop is taken over and re-run.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use crate::agent_loop::TurnHub;
use crate::session::{
    BeginCommand, CrashRecovery, SessionEvent, SessionEventData, SessionRecord, SessionStore,
};

/// How long a crashed creation blocks its id before a redelivery takes it
/// over (creations finish in milliseconds; the lease only bounds crashes).
const CREATE_LEASE: Duration = Duration::from_secs(900);
/// How long a crashed message blocks its command id before reconciliation
/// — deliberately past any plausible turn (32 model round-trips), so a
/// live turn is never reconciled under its executor.
const MESSAGE_LEASE: Duration = Duration::from_secs(5400);
/// The lease of the stop command.
const STOP_LEASE: Duration = Duration::from_secs(900);

/// How the operation concluded: executed by this call, or replayed from
/// the store. Faces use it to stay honest (no duplicate lifecycle events,
/// an accurate status code).
#[derive(Debug, Clone, PartialEq)]
pub enum OpOutcome<T> {
    /// This call performed the effect.
    Executed(T),
    /// The effect happened before (or elsewhere); this is the stored
    /// result, verbatim.
    Replayed(T),
}

impl<T> OpOutcome<T> {
    /// The value, whichever way it arrived.
    #[must_use]
    pub fn into_inner(self) -> T {
        match self {
            OpOutcome::Executed(value) | OpOutcome::Replayed(value) => value,
        }
    }

    /// Whether this call performed the effect.
    #[must_use]
    pub fn was_executed(&self) -> bool {
        matches!(self, OpOutcome::Executed(_))
    }
}

/// The operation error, shaped for both faces: the HTTP layer maps it to a
/// status code, the command face will map it to a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsError {
    /// No session with this id exists (`404`).
    NotFound(String),
    /// The id exists with different content, or the session runs another
    /// turn (`409`).
    Conflict(String),
    /// Another instance is executing this id right now (`409`, retryable
    /// by redelivery).
    InProgress(String),
    /// The operation failed; transient failures are retryable under the
    /// same id, terminal ones replay this same error (`500`).
    Failed(String),
}

impl std::fmt::Display for OpsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpsError::NotFound(message)
            | OpsError::Conflict(message)
            | OpsError::InProgress(message)
            | OpsError::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for OpsError {}

/// Maps a store failure to the internal error it is.
fn internal(error: impl std::fmt::Display) -> OpsError {
    OpsError::Failed(format!("the idempotence store failed: {error}"))
}

/// The sha256 hex of some canonical bytes.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// The canonical hash of one command request: same id with a different
/// kind, session or payload is a conflict, and this is what proves it.
/// Public for reconciliation tooling (and the tests that seed crashed
/// creators).
#[must_use]
pub fn request_hash(kind: &str, session_id: Uuid, payload: &serde_json::Value) -> String {
    let canonical = serde_json::json!({
        "kind": kind,
        "session_id": session_id,
        "payload": payload,
    });
    sha256_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// The canonical content of a session creation: the get-or-create
/// identity of the request (ADR-0016 — the caller generates the session
/// id, the owning service binds it durably).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateContent {
    /// The client-generated session id — the idempotency key.
    pub session_id: Uuid,
    /// The provider profile the session runs.
    pub provider_profile: String,
    /// The model within the profile.
    pub model: String,
    /// The system prompt every turn runs with.
    pub system_prompt: String,
    /// The sandbox environment the session is bound to, when there is one.
    pub env_id: Option<Uuid>,
    /// The declared tool names.
    pub tools: Vec<String>,
    /// The principal the guard verified — the session's owner.
    pub principal_id: Uuid,
}

impl CreateContent {
    /// The canonical hash of this creation's content. Public for the
    /// tests that seed crashed creators.
    #[must_use]
    pub fn hash(&self) -> String {
        request_hash(
            "create",
            self.session_id,
            &serde_json::json!({
                "provider_profile": self.provider_profile,
                "model": self.model,
                "system_prompt": self.system_prompt,
                "env_id": self.env_id,
                "tools": self.tools,
                "principal_id": self.principal_id,
            }),
        )
    }

    /// Whether a stored session record is this creation's content — the
    /// crash-adoption check.
    fn matches(&self, record: &SessionRecord) -> bool {
        record.id == self.session_id
            && record.provider_profile == self.provider_profile
            && record.model == self.model
            && record.system_prompt == self.system_prompt
            && record.env_id == self.env_id
            && record.tools == self.tools
            && record.principal_id == self.principal_id
    }
}

/// Creates (or gets) a session, exactly once per client-generated
/// `session_id`: same id with the same content and owner replays the
/// stored record; different content is a conflict; a creation in flight
/// elsewhere reports `InProgress`; a crashed creation is reconciled
/// against the sessions table (adopted when the row landed, created when
/// absent) before this call returns.
///
/// # Errors
///
/// [`OpsError::Conflict`] on content mismatch, [`OpsError::InProgress`]
/// while another instance creates, [`OpsError::Failed`] on creation or
/// store failure.
pub async fn create_session(
    store: &SessionStore,
    content: &CreateContent,
) -> Result<OpOutcome<SessionRecord>, OpsError> {
    let session_id = content.session_id;
    match store
        .begin_command(
            session_id,
            session_id,
            "create",
            &content.hash(),
            CREATE_LEASE,
            CrashRecovery::Retry,
        )
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "session {session_id} already exists with different content or owner"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "session {session_id} is being created by another instance; retry"
        ))),
        BeginCommand::Replay(result) => {
            let record: SessionRecord = serde_json::from_value(result)
                .map_err(|e| internal(format_args!("stored session record: {e}")))?;
            Ok(OpOutcome::Replayed(record))
        }
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Fresh => create_fresh(store, content).await,
        BeginCommand::FreshAfterCrash => {
            // the previous creator crashed between the insert and the
            // completion: the sessions table tells the truth
            match store.find_session(session_id).await.map_err(internal)? {
                Some(record) if content.matches(&record) => {
                    let record_json = serde_json::to_value(&record)
                        .map_err(|e| internal(format_args!("record: {e}")))?;
                    store
                        .complete_command(session_id, &record_json)
                        .await
                        .map_err(internal)?;
                    Ok(OpOutcome::Replayed(record))
                }
                Some(_) => {
                    let message = format!(
                        "session {session_id} already exists with different content or owner"
                    );
                    store
                        .fail_command(session_id, false, &message)
                        .await
                        .map_err(internal)?;
                    Err(OpsError::Conflict(message))
                }
                None => create_fresh(store, content).await,
            }
        }
    }
}

/// The store half of a claimed creation: insert, then complete; a failure
/// is recorded as retryable (the insert either landed — the crash
/// adoption finds it — or did not).
async fn create_fresh(
    store: &SessionStore,
    content: &CreateContent,
) -> Result<OpOutcome<SessionRecord>, OpsError> {
    let session = SessionRecord {
        id: content.session_id,
        principal_id: content.principal_id,
        provider_profile: content.provider_profile.clone(),
        model: content.model.clone(),
        system_prompt: content.system_prompt.clone(),
        env_id: content.env_id,
        tools: content.tools.clone(),
        status: crate::session::SessionStatus::Active,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    match store.insert_session(&session).await {
        Ok(stored) => {
            let record_json =
                serde_json::to_value(&stored).map_err(|e| internal(format_args!("record: {e}")))?;
            store
                .complete_command(content.session_id, &record_json)
                .await
                .map_err(internal)?;
            // no log line here: the creation's line belongs to the caller that
            // runs the real effects — `http::finish_create` and the NATS
            // command's own executed arm — so every path logs it exactly once
            Ok(OpOutcome::Executed(stored))
        }
        Err(e) => {
            let message = e.to_string();
            store
                .fail_command(content.session_id, true, &message)
                .await
                .map_err(internal)?;
            Err(OpsError::Failed(message))
        }
    }
}

/// The stored form of a message result: the turn id, its exit reason and
/// the event window — the replay re-streams the stored events, never a
/// second turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredMessage {
    /// The turn id (the user message id).
    turn_id: Uuid,
    /// The turn's exit reason (`answered`, `stopped`, `error`).
    outcome: String,
    /// The seq of the turn's user message event.
    first_seq: u64,
    /// The seq of the turn's exit event.
    last_seq: u64,
}

/// The begin half of a message: everything that can fail before a turn
/// starts, decided synchronously so the face can answer with a real
/// status code.
#[derive(Debug)]
pub enum MessagePlan {
    /// The command ran already: the stored turn's identity and events —
    /// everything [`message_reply`] needs to rebuild the exact original
    /// reply, never a second run.
    Replay {
        /// The stored turn id.
        turn_id: Uuid,
        /// The stored exit reason (`answered`, `stopped`, `error`).
        outcome: String,
        /// The stored turn's events, in order.
        events: Vec<SessionEvent>,
    },
    /// This caller owns the execution: run the turn, then
    /// [`complete_message`].
    Fresh,
}

/// The one message-reply shape — the turn id, its exit reason and the
/// turn's events — built here and ONLY here, so the fresh tail, the
/// handler-level replay and the envelope-level fallback answer a
/// redelivery with the identical reply (ADR-0016 §4: completed is
/// terminal, the stored result replays exactly).
#[must_use]
pub fn message_reply(turn_id: Uuid, outcome: &str, events: &[SessionEvent]) -> serde_json::Value {
    serde_json::json!({
        "turn_id": turn_id,
        "outcome": outcome,
        "events": events,
    })
}

/// Begins a message, exactly once per `command_id`: the replay, the
/// conflict, the in-progress report or the claimed execution — before any
/// turn starts. A crashed message is never silently re-run (the turn's
/// partial events are durable; a second run would double them): the
/// reconciled row replays its terminal error.
///
/// # Errors
///
/// [`OpsError::Conflict`] on payload mismatch, [`OpsError::InProgress`]
/// while another instance runs the command, [`OpsError::Failed`]
/// otherwise.
pub async fn begin_message(
    store: &SessionStore,
    session_id: Uuid,
    command_id: Uuid,
    content: &str,
) -> Result<MessagePlan, OpsError> {
    let hash = request_hash(
        "message",
        session_id,
        &serde_json::json!({"content": content}),
    );
    match store
        .begin_command(
            command_id,
            session_id,
            "message",
            &hash,
            MESSAGE_LEASE,
            CrashRecovery::Terminal,
        )
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::Replay(result) => {
            let stored: StoredMessage = serde_json::from_value(result)
                .map_err(|e| internal(format_args!("stored message result: {e}")))?;
            let events = turn_events(store, session_id, &stored).await?;
            Ok(MessagePlan::Replay {
                turn_id: stored.turn_id,
                outcome: stored.outcome,
                events,
            })
        }
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Fresh => Ok(MessagePlan::Fresh),
        BeginCommand::FreshAfterCrash => {
            unreachable!("a terminal-recovery kind never takes over a crashed row")
        }
    }
}

/// Records the message's result: the turn id, its exit reason and the
/// event window, read back from the session store — the turn's events are
/// the truth, the journal only points at them.
///
/// # Errors
///
/// Returns an error when the turn's events are incomplete (no user
/// message or no exit — the caller must fail the command instead), when
/// the command is no longer in flight, or when the database fails.
pub async fn complete_message(
    store: &SessionStore,
    command_id: Uuid,
    session_id: Uuid,
    turn_id: Uuid,
    outcome: &str,
) -> Result<(), OpsError> {
    let events = store.list_events(session_id).await.map_err(internal)?;
    let first_seq = events.iter().find_map(|event| match &event.data {
        SessionEventData::Message(message) if message.message_id == turn_id => {
            Some(event.data.seq())
        }
        _ => None,
    });
    let last_seq = events.iter().find_map(|event| match &event.data {
        SessionEventData::Exit(exit) if exit.turn_id == turn_id => Some(event.data.seq()),
        _ => None,
    });
    let (Some(first_seq), Some(last_seq)) = (first_seq, last_seq) else {
        return Err(OpsError::Failed(format!(
            "the turn {turn_id} left no complete event window; its result cannot be recorded"
        )));
    };
    let stored = StoredMessage {
        turn_id,
        outcome: outcome.to_string(),
        first_seq,
        last_seq,
    };
    let result =
        serde_json::to_value(&stored).map_err(|e| internal(format_args!("message result: {e}")))?;
    store
        .complete_command(command_id, &result)
        .await
        .map_err(internal)
}

/// Records a message failure: transient when the turn provably never
/// started (its user message never landed — re-running doubles nothing),
/// terminal otherwise.
///
/// # Errors
///
/// Returns an error when the database fails; a row no longer in flight is
/// ignored.
pub async fn fail_message(
    store: &SessionStore,
    command_id: Uuid,
    session_id: Uuid,
    turn_id: Uuid,
    error: &str,
) -> Result<(), OpsError> {
    let started = turn_started(store, session_id, turn_id).await?;
    store
        .fail_command(command_id, !started, error)
        .await
        .map_err(internal)
}

/// Whether the turn's user message event landed — the transient/terminal
/// boundary for a failed message.
///
/// # Errors
///
/// Returns an error when the database cannot answer.
pub async fn turn_started(
    store: &SessionStore,
    session_id: Uuid,
    turn_id: Uuid,
) -> Result<bool, OpsError> {
    let events = store.list_events(session_id).await.map_err(internal)?;
    Ok(events.iter().any(|event| match &event.data {
        SessionEventData::Message(message) => message.message_id == turn_id,
        _ => false,
    }))
}

/// The events of one stored turn, in order — the replay's stream.
async fn turn_events(
    store: &SessionStore,
    session_id: Uuid,
    stored: &StoredMessage,
) -> Result<Vec<SessionEvent>, OpsError> {
    let events = store.list_events(session_id).await.map_err(internal)?;
    let window: Vec<SessionEvent> = events
        .into_iter()
        .filter(|event| {
            let seq = event.data.seq();
            seq >= stored.first_seq && seq <= stored.last_seq
        })
        .collect();
    if window.is_empty() {
        return Err(OpsError::Failed(format!(
            "the stored turn {} has no events in the session store",
            stored.turn_id
        )));
    }
    Ok(window)
}

/// The events of one turn by its id, in order — the messaging face reads
/// the completed turn back for its reply, never re-running it.
///
/// # Errors
///
/// Returns an error when the turn's events are missing or the database
/// cannot answer.
pub async fn turn_events_of(
    store: &SessionStore,
    session_id: Uuid,
    turn_id: Uuid,
) -> Result<Vec<SessionEvent>, OpsError> {
    let events = store.list_events(session_id).await.map_err(internal)?;
    let first_seq = events.iter().find_map(|event| match &event.data {
        SessionEventData::Message(message) if message.message_id == turn_id => {
            Some(event.data.seq())
        }
        _ => None,
    });
    let last_seq = events.iter().find_map(|event| match &event.data {
        SessionEventData::Exit(exit) if exit.turn_id == turn_id => Some(event.data.seq()),
        _ => None,
    });
    let (Some(first_seq), Some(last_seq)) = (first_seq, last_seq) else {
        return Err(OpsError::Failed(format!(
            "the turn {turn_id} has no complete event window in the session store"
        )));
    };
    turn_events(
        store,
        session_id,
        &StoredMessage {
            turn_id,
            outcome: String::new(),
            first_seq,
            last_seq,
        },
    )
    .await
}

/// Stops the session's running turn, exactly once per `command_id`. The
/// effect is idempotent by nature — re-stopping never doubles anything —
/// so a crashed stop is taken over and re-run, and a replay reports the
/// flag the first execution recorded.
///
/// # Errors
///
/// [`OpsError::Conflict`] on id mismatch, [`OpsError::InProgress`] while
/// another instance stops, [`OpsError::Failed`] otherwise.
pub async fn stop_session(
    store: &SessionStore,
    turns: &TurnHub,
    session_id: Uuid,
    command_id: Uuid,
) -> Result<OpOutcome<bool>, OpsError> {
    let hash = request_hash("stop", session_id, &serde_json::Value::Null);
    match store
        .begin_command(
            command_id,
            session_id,
            "stop",
            &hash,
            STOP_LEASE,
            CrashRecovery::Retry,
        )
        .await
        .map_err(internal)?
    {
        BeginCommand::Conflict => Err(OpsError::Conflict(format!(
            "command {command_id} already exists with a different request"
        ))),
        BeginCommand::InProgress => Err(OpsError::InProgress(format!(
            "command {command_id} is executing on another instance; retry"
        ))),
        BeginCommand::Replay(result) => Ok(OpOutcome::Replayed(
            result["stopped"].as_bool().unwrap_or(false),
        )),
        BeginCommand::ReplayFailure(error) => Err(OpsError::Failed(error)),
        BeginCommand::Fresh | BeginCommand::FreshAfterCrash => {
            let stopped = turns.stop(session_id);
            store
                .complete_command(command_id, &serde_json::json!({ "stopped": stopped }))
                .await
                .map_err(internal)?;
            Ok(OpOutcome::Executed(stopped))
        }
    }
}
