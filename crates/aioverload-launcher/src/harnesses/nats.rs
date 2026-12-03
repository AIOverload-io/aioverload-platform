//! The reusable NATS command client of the ours-harness session face
//! (ADR-0013, ADR-0016): how the launcher drives the harness's durable
//! command face — `harness.v0.session.<id>.cmd.{create,message,stop}` —
//! and gets its result back, without touching the HTTP API and without
//! ever seeing a redelivery. The messaging twin of
//! [`crate::harnesses::ours::HarnessApiClient`], inspired by the sandbox's
//! command client.
//!
//! One call is one envelope:
//!
//! 1. the client subscribes to the session's correlated reply subject
//!    (`harness.v0.session.<id>.evt.reply`) **before** publishing;
//! 2. it serializes the envelope (whose id is the caller-chosen command
//!    id — the idempotence key), hashes the exact bytes, mints a fresh
//!    proof through the [`ProofMinter`] port (the production
//!    [`IamProofMinter`] calls iam's `POST /v0/command-proofs`), and
//!    publishes on the command subject with the proof header and
//!    `Nats-Msg-Id` set to the command id;
//! 3. it waits, bounded, for the reply whose correlation id matches; an
//!    `Ok` outcome maps to the verb's typed result, an `Err` outcome is
//!    the service's honest error.
//!
//! **Honest republication.** A missing reply (a transient the face naks, a
//! lost reply event) is retried by republishing the *same envelope bytes*
//! — same command id, so the store replays or safely resumes — with a
//! *fresh proof* (proofs are single-subject, sixty-second credentials) and
//! a *new* `Nats-Msg-Id` (suffixed per attempt, so the stream's duplicate
//! window does not filter the retry). The store arbitrates: never a second
//! effect, always the identical result. The proof is a credential until
//! expiry: it is never logged, never persisted, never part of an error
//! message.
//!
//! **No durable bearer crosses the bus.** The proof is minted from the
//! agent's delegated token, which stays in the launcher — only the
//! sixty-second, single-subject proof travels, and a command proof is
//! never reused as an API bearer.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use aioverload_events::command::{
    CommandOutcome, CommandReply, PROOF_HEADER, ProofMinter, payload_hash,
};
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};

use crate::state::RunEvent;

/// The subject domain of the harness command face.
const DOMAIN: &str = "harness";
/// The subject kind of the harness command face.
const KIND: &str = "session";
/// The subject version of the harness command face.
const VERSION: Version = Version::V0;

/// The correlated reply subject of one session's commands:
/// `harness.v0.session.<session_id>.evt.reply` — the harness's own
/// constant, mirrored (the launcher consumes the harness crate only as a
/// dev-dependency, so the wire vocabulary lives here).
///
/// # Errors
///
/// Returns an error when the session id does not form a valid subject
/// segment.
fn reply_subject(session_id: Uuid) -> SharedResult<Subject> {
    Subject::new(DOMAIN, VERSION, format!("session.{session_id}.evt.reply"))
}

/// The `create` command payload — the harness's `CreateSessionCommand`,
/// mirrored field for field: the session's content, nothing else (the
/// session id is the subject's, the owner is the verified principal's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSessionCommand {
    /// The provider profile from the model catalog, e.g. `mistral`.
    provider_profile: String,
    /// The model within the profile, e.g. `mistral-small-latest`.
    model: String,
    /// The system prompt every turn runs with; empty means none.
    #[serde(default)]
    system_prompt: String,
    /// The sandbox environment the session is bound to, when there is one.
    #[serde(default)]
    env_id: Option<Uuid>,
    /// The declared tool names, resolved against the tool registry.
    #[serde(default)]
    tools: Vec<String>,
}

/// The `message` command payload — the harness's `MessageCommand`,
/// mirrored: one user message, one turn. The command id is the envelope
/// id; the session id is the subject's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCommand {
    /// The message text.
    content: String,
}

/// The `stop` command payload — the harness's `StopCommand`, mirrored:
/// empty, the subject names everything, the envelope id is the command id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopCommand {}

/// The default total wait for one command's reply. Generous: the `message`
/// command awaits the whole turn.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
/// The default number of publications of one envelope (the first plus
/// honest republications).
const DEFAULT_ATTEMPTS: u32 = 3;

/// The production proof minter: iam's `POST /v0/command-proofs`, called
/// with the publishing principal's own credential (the agent's delegated
/// token for the ours leg). The proof binds to the authenticated caller,
/// the exact subject and the exact payload hash, for at most sixty
/// seconds. The proof is never logged or persisted.
pub struct IamProofMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: reqwest::Url,
    /// The publisher's credential.
    token: String,
}

impl IamProofMinter {
    /// Builds the minter for an iam API at `iam_base`, presenting `token`
    /// as the publisher's credential.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid.
    pub fn new(iam_base: &str, token: impl Into<String>) -> SharedResult<Self> {
        let mut iam_base = reqwest::Url::parse(iam_base)
            .map_err(|e| format!("the iam URL `{iam_base}` is invalid: {e}"))?;
        iam_base
            .path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .pop_if_empty();
        Ok(IamProofMinter {
            http: reqwest::Client::new(),
            iam_base,
            token: token.into(),
        })
    }
}

impl std::fmt::Debug for IamProofMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the credential never prints
        f.debug_struct("IamProofMinter")
            .field("iam_base", &self.iam_base.as_str())
            .field("token", &"(redacted)")
            .finish()
    }
}

impl ProofMinter for IamProofMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> aioverload_events::command::BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let mut url = self.iam_base.clone();
            url.path_segments_mut()
                .map_err(|_| "the iam URL has no path segments".to_string())?
                .extend(["v0", "command-proofs"]);
            let response = self
                .http
                .post(url)
                .bearer_auth(&self.token)
                .json(&serde_json::json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("the iam API is unreachable: {e}"))?;
            let status = response.status();
            let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the command proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// The turn's reply to a `message` command: the turn's id, its outcome
/// reason, and its events in the platform's run-event taxonomy.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageReply {
    /// The turn's id.
    pub turn_id: Uuid,
    /// The outcome reason (`answered`, `stopped`, `error`).
    pub outcome: String,
    /// The turn's events, in order.
    pub events: Vec<RunEvent>,
}

/// The reusable NATS command client of the ours-harness session face.
/// Cloning is cheap; the bus connection is shared.
#[derive(Clone)]
pub struct HarnessCommandClient {
    /// The bus.
    bus: EventBus,
    /// The proof minter (the IAM port).
    minter: Arc<dyn ProofMinter>,
    /// The envelope source.
    source: String,
    /// The total bounded wait for one command's reply.
    timeout: Duration,
    /// How many times one envelope is published (first try plus honest
    /// republications).
    attempts: u32,
}

impl HarnessCommandClient {
    /// A client over the bus with the given proof minter, the default
    /// source (`launcher-service`), a 300-second bounded wait (the
    /// `message` command awaits the whole turn) and up to three
    /// publications per envelope.
    #[must_use]
    pub fn new(bus: EventBus, minter: Arc<dyn ProofMinter>) -> Self {
        HarnessCommandClient {
            bus,
            minter,
            source: "launcher-service".to_string(),
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
        }
    }

    /// Sets the envelope source (the calling service's name).
    #[must_use]
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = source.into();
        self
    }

    /// Sets the total bounded wait for one command's reply.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets how many times one envelope is published before the wait is
    /// declared an honest timeout.
    #[must_use]
    pub fn with_attempts(mut self, attempts: u32) -> Self {
        self.attempts = attempts.max(1);
        self
    }

    /// The one primitive: publish the envelope for `verb` on `session_id`,
    /// wait bounded for the correlated reply, and return its `Ok` value —
    /// or the service's honest error, or an honest timeout.
    async fn call(
        &self,
        verb: &str,
        session_id: Uuid,
        command_id: Uuid,
        payload: serde_json::Value,
    ) -> SharedResult<serde_json::Value> {
        let subject = aioverload_events::command::command_subject(
            DOMAIN,
            VERSION,
            KIND,
            session_id.to_string(),
            verb,
        )?;
        let reply_subject = reply_subject(session_id)?;
        let mut envelope = EventEnvelope::new(self.source.clone(), payload);
        envelope.id = command_id;
        envelope = envelope.with_correlation_id(command_id);
        let bytes = serde_json::to_vec(&envelope)
            .map_err(|e| format!("the `{verb}` command does not serialize: {e}"))?;
        let hash = payload_hash(&bytes);
        // subscribe BEFORE publishing: no reply can slip between the
        // publish and the subscription
        let mut replies = self
            .bus
            .client()
            .subscribe(reply_subject.to_string())
            .await
            .map_err(|e| format!("subscribing to `{reply_subject}` failed: {e}"))?;
        let per_attempt = (self.timeout / self.attempts).max(Duration::from_secs(1));
        for attempt in 0..self.attempts {
            // a fresh proof per publication — single-subject, short-lived —
            // and a fresh Nats-Msg-Id so the duplicate window does not
            // filter the republication; the envelope id never changes
            let proof = self.minter.mint(&subject, &hash).await?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert(PROOF_HEADER, proof.as_str());
            let message_id = if attempt == 0 {
                command_id.to_string()
            } else {
                format!("{command_id}-r{attempt}")
            };
            headers.insert(async_nats::header::NATS_MESSAGE_ID, message_id.as_str());
            self.bus
                .jetstream()
                .publish_with_headers(&subject, headers, bytes.clone())
                .await
                .map_err(|e| format!("publishing the `{verb}` command failed: {e}"))?;
            let deadline = tokio::time::Instant::now() + per_attempt;
            loop {
                let received =
                    tokio::time::timeout_at(deadline, futures::StreamExt::next(&mut replies)).await;
                let message = match received {
                    Ok(Some(message)) => message,
                    Ok(None) => {
                        return Err("the reply subscription ended unexpectedly"
                            .to_string()
                            .into());
                    }
                    Err(_elapsed) => break, // republish honestly
                };
                let Ok(envelope) =
                    serde_json::from_slice::<EventEnvelope<serde_json::Value>>(&message.payload)
                else {
                    continue; // not an envelope: not ours
                };
                if envelope.correlation_id != Some(command_id) {
                    continue; // another command's reply on this session
                }
                let reply: CommandReply<serde_json::Value> =
                    serde_json::from_value(envelope.payload).map_err(|e| {
                        format!("the reply for command {command_id} does not parse: {e}")
                    })?;
                return match reply.outcome {
                    CommandOutcome::Ok(value) => Ok(value),
                    CommandOutcome::Err(reason) => Err(reason.into()),
                };
            }
        }
        Err(format!(
            "no reply for command {command_id} (`{subject}`) after {} publications; \
             the command may still complete — redelivering the same envelope replays \
             its recorded reply, and the audit trail names any denial",
            self.attempts
        )
        .into())
    }

    /// Creates (or gets) the session `session_id` — the subject and the
    /// envelope id both carry the caller-generated session id (ADR-0016).
    /// The verified publisher (the agent, on behalf of its delegator) owns
    /// the session it creates.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error (conflict, in-progress,
    /// failure) or an honest timeout.
    pub async fn create_session(
        &self,
        session_id: Uuid,
        provider_profile: &str,
        model: Option<&str>,
        system_prompt: &str,
        env_id: Option<Uuid>,
        tools: &[String],
    ) -> SharedResult<()> {
        // the harness's session API names `model` a required field — an
        // absent or empty model is a launcher-side bug (the config
        // validation already refuses an ours profile without one; this is
        // the defense in depth), never a wire value to send
        let model = model
            .filter(|model| !model.trim().is_empty())
            .ok_or(
                "the ours-harness session API requires a model at creation — the launch profile must set `model`",
            )?;
        let payload = serde_json::to_value(CreateSessionCommand {
            provider_profile: provider_profile.to_string(),
            model: model.to_string(),
            system_prompt: system_prompt.to_string(),
            env_id,
            tools: tools.to_vec(),
        })
        .map_err(|e| format!("the create command does not serialize: {e}"))?;
        self.call("create", session_id, session_id, payload).await?;
        Ok(())
    }

    /// Sends the turn's prompt and collects its events — the `message`
    /// command awaits the whole turn, so the reply carries the turn's
    /// events (stored or fresh). `command_id` is the caller's idempotence
    /// key for this call, distinct from the session id.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error or an honest timeout.
    pub async fn send_message(
        &self,
        session_id: Uuid,
        command_id: Uuid,
        content: &str,
    ) -> SharedResult<MessageReply> {
        let payload = serde_json::to_value(MessageCommand {
            content: content.to_string(),
        })
        .map_err(|e| format!("the message command does not serialize: {e}"))?;
        let value = self
            .call("message", session_id, command_id, payload)
            .await?;
        let turn_id: Uuid = value["turn_id"]
            .as_str()
            .ok_or("the message reply has no turn id")?
            .parse()
            .map_err(|e| format!("the message reply's turn id is not a uuid: {e}"))?;
        let outcome = value["outcome"]
            .as_str()
            .ok_or("the message reply has no outcome")?
            .to_string();
        let events = value["events"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|event| {
                let kind = event["data"]["kind"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let data = event["data"]["data"].clone();
                RunEvent::new(&kind, data)
            })
            .collect();
        Ok(MessageReply {
            turn_id,
            outcome,
            events,
        })
    }

    /// Stops the session's running turn, exactly once per `command_id`.
    ///
    /// # Errors
    ///
    /// Returns the service's honest error or an honest timeout.
    pub async fn stop_session(&self, session_id: Uuid, command_id: Uuid) -> SharedResult<bool> {
        let payload = serde_json::to_value(StopCommand {})
            .map_err(|e| format!("the stop command does not serialize: {e}"))?;
        let value = self.call("stop", session_id, command_id, payload).await?;
        Ok(value["stopped"].as_bool().unwrap_or(false))
    }
}

impl std::fmt::Debug for HarnessCommandClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the minter holds a credential: nothing of it prints
        f.debug_struct("HarnessCommandClient")
            .field("source", &self.source)
            .field("timeout", &self.timeout)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}
