//! The workflows command client (ADR-0025 §5, ADR-0026 §7): how an
//! assignment starts the story-refinement workflow, how a decide starts the
//! story-implementation workflow, and how a cancelled Story cancels its
//! execution — the guarded, journaled NATS commands with a fresh proof and
//! a deterministic envelope id, awaited within a bounded wait. The
//! connectors `start.rs` pattern, pointed at workflows' execution faces.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{ProofMinter, command_subject};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use aioverload_shared::SharedResult;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ids;

/// The start leg's bound: 5 s.
pub const START_BOUND: Duration = Duration::from_secs(5);
/// The cancel leg's bound: 5 s (ADR-0026 §7).
pub const CANCEL_BOUND: Duration = Duration::from_secs(5);

/// Why a cancel did not settle (ADR-0026 §7) — the two cases the envelope
/// discipline distinguishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelError {
    /// The cancel executed but was refused (the reply's `Err`) — Final in
    /// the workflows journal: re-publishing the same envelope would only
    /// replay the recorded Err, so the next drive uses a fresh envelope.
    Refused(String),
    /// No correlated reply (a publish failure, a timeout, a broken
    /// subscription) — the outcome is unknown: the next drive re-publishes
    /// the same deterministic envelope, which the journal dedups when the
    /// first attempt did land.
    Transport(String),
}

impl std::fmt::Display for CancelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CancelError::Refused(error) => write!(f, "the cancel was refused: {error}"),
            CancelError::Transport(error) => write!(f, "the cancel outcome is unknown: {error}"),
        }
    }
}

impl std::error::Error for CancelError {}

/// The workflows command client: the bus, the proof minter (the service's
/// own iam credential) and the service token (the delegation introspection
/// credential).
pub struct StartClient {
    /// The bus the commands ride.
    bus: EventBus,
    /// Mints the commands' proofs.
    minter: Arc<dyn ProofMinter>,
    /// The service's own iam credential (the delegation introspection read).
    service_token: String,
}

impl StartClient {
    /// Builds the client.
    #[must_use]
    pub fn new(
        bus: EventBus,
        minter: Arc<dyn ProofMinter>,
        service_token: impl Into<String>,
    ) -> Self {
        StartClient {
            bus,
            minter,
            service_token: service_token.into(),
        }
    }

    /// The service token (the delegation introspection credential).
    #[must_use]
    pub fn service_token(&self) -> String {
        self.service_token.clone()
    }

    /// Starts a workflow for one execution: the guarded, journaled start
    /// command with the deterministic envelope id, awaited within
    /// [`START_BOUND`]. A redelivery re-publishes the *same* envelope, and
    /// the workflows journal deduplicates it. The `initiator_id` is the
    /// item's persisted initiator — the reporter for a human-reported
    /// item, the authenticated human assigner/decider for an imported one
    /// (ADR-0035 §5) — derived server-side from the item row and the
    /// verified actor, never from caller input, so the human the work is
    /// for can read the execution and its runs through the members arm
    /// (ADR-0012).
    ///
    /// # Errors
    ///
    /// Returns an error when the publish fails, the reply does not correlate,
    /// the start is refused, or the reply times out.
    pub async fn start_workflow(
        &self,
        workflow: (String, u32),
        execution_id: Uuid,
        job_id: Uuid,
        correlation_id: Uuid,
        input: Value,
        initiator_id: Uuid,
    ) -> SharedResult<Uuid> {
        let (name, version) = workflow;
        let subject = command_subject(
            "workflows",
            Version::V0,
            "execution",
            execution_id.to_string(),
            "start",
        )?;
        let payload = json!({
            "name": name,
            "version": version,
            "execution_id": execution_id.to_string(),
            "input": input,
            "job_id": job_id,
            "correlation_id": correlation_id,
            "causation_id": correlation_id,
            "initiator_id": initiator_id,
        });
        let mut envelope = EventEnvelope::new("workitems-service", payload);
        envelope.id = ids::start_envelope_id(execution_id);
        envelope.correlation_id = Some(correlation_id);
        envelope.causation_id = Some(correlation_id);

        let reply = self
            .publish_and_await(&subject, &envelope, execution_id, START_BOUND)
            .await?;
        if let Some(error) = reply["outcome"]["Err"].as_str() {
            return Err(format!("the start was refused: {error}").into());
        }
        Ok(execution_id)
    }

    /// Cancels one execution (ADR-0026 §7): the guarded, journaled cancel
    /// command with the given envelope id — deterministic for the first
    /// attempt and transport retries, fresh after an executed-but-Err'd
    /// cancel — awaited within [`CANCEL_BOUND`]. The workitems service owns
    /// the executions it started, so the owner-gated cancel passes.
    ///
    /// # Errors
    ///
    /// [`CancelError::Refused`] when the cancel executed but was answered
    /// Err (Final in the journal); [`CancelError::Transport`] when no
    /// correlated reply arrived.
    pub async fn cancel_execution(
        &self,
        execution_id: Uuid,
        envelope_id: Uuid,
        correlation_id: Uuid,
    ) -> Result<(), CancelError> {
        let subject = command_subject(
            "workflows",
            Version::V0,
            "execution",
            execution_id.to_string(),
            "cancel",
        )
        .map_err(|e| CancelError::Transport(e.to_string()))?;
        // the cancel payload is empty — the subject names the execution
        let mut envelope = EventEnvelope::new("workitems-service", json!({}));
        envelope.id = envelope_id;
        envelope.correlation_id = Some(correlation_id);
        envelope.causation_id = Some(correlation_id);
        let reply = self
            .publish_and_await(&subject, &envelope, execution_id, CANCEL_BOUND)
            .await
            .map_err(|e| CancelError::Transport(e.to_string()))?;
        if let Some(error) = reply["outcome"]["Err"].as_str() {
            return Err(CancelError::Refused(error.to_string()));
        }
        Ok(())
    }

    /// Publishes one command envelope with a fresh proof and awaits its
    /// correlated reply on the execution's reply channel within `bound`.
    async fn publish_and_await(
        &self,
        subject: &aioverload_events::subject::Subject,
        envelope: &EventEnvelope<Value>,
        execution_id: Uuid,
        bound: Duration,
    ) -> SharedResult<Value> {
        let reply_subject = format!("workflows.v0.execution.{execution_id}.evt.reply");
        let mut replies = self.bus.client().subscribe(reply_subject).await?;
        self.bus
            .publish_command(subject, envelope, self.minter.as_ref())
            .await?;

        let reply = tokio::time::timeout(bound, async {
            use futures::StreamExt;
            replies.next().await
        })
        .await
        .map_err(|_| format!("the command reply timed out within {}s", bound.as_secs()))?
        .ok_or_else(|| "the reply subscription ended".to_string())?;
        let reply: EventEnvelope<Value> = serde_json::from_slice(&reply.payload)?;
        if reply.payload["command_id"].as_str() != Some(envelope.id.to_string().as_str()) {
            return Err("the command reply does not correlate to the command".into());
        }
        Ok(reply.payload)
    }
}
