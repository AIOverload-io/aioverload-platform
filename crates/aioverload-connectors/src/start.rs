//! The idempotent start client (ADR-0022 §4, §5): how a verified trigger
//! delivery starts a workflow — the guarded, journaled NATS start command
//! with a fresh proof, deterministic ids, and the correlated reply within a
//! bounded wait. The connector never calls the orchestrator's HTTP face:
//! the start is internal guarded traffic (ADR-0013, ADR-0016).
//!
//! Every incomplete redelivery re-drives this start; the deterministic ids
//! make the orchestrator's journal/projection replay it (`replayed: true`),
//! never duplicate. The payload is the orchestrator's start-command wire
//! shape as plain JSON — the connector never imports the orchestrator.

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

/// The start leg's bound (ADR-0022 §4): 5 s, inside the vendor's ack window.
pub const START_BOUND: Duration = Duration::from_secs(5);

/// One workflow start, as a trigger delivery drives it.
#[derive(Debug, Clone)]
pub struct StartRequest {
    /// The definition name.
    pub name: String,
    /// The definition version to pin.
    pub version: u32,
    /// The delivery id — the deterministic id derivations' input.
    pub delivery_id: String,
    /// The input data of the execution.
    pub input: Value,
    /// The Job this execution belongs to (one Job, one execution).
    pub job_id: Uuid,
    /// The causal root (the WorkItem).
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
}

/// The idempotent start client: the bus and the proof minter (the
/// connector's own iam credential).
pub struct StartClient {
    /// The bus the start command rides.
    bus: EventBus,
    /// Mints the start command's proof.
    minter: Arc<dyn ProofMinter>,
    /// The connector's service name, as the envelope source.
    service: String,
}

impl StartClient {
    /// Builds the client.
    #[must_use]
    pub fn new(bus: EventBus, minter: Arc<dyn ProofMinter>, service: impl Into<String>) -> Self {
        StartClient {
            bus,
            minter,
            service: service.into(),
        }
    }

    /// Publishes the guarded, journaled start command and awaits its
    /// correlated reply within [`START_BOUND`]. The execution id is the
    /// deterministic delivery derivation; the envelope id its own
    /// derivation — a redelivery re-publishes the *same* envelope, and the
    /// orchestrator's journal deduplicates it.
    ///
    /// # Errors
    ///
    /// Returns an error when the publish fails, the reply does not
    /// correlate, the start is refused, or the reply times out — the caller
    /// maps the failure to the vendor's redelivery signal.
    pub async fn start(&self, request: &StartRequest) -> SharedResult<Uuid> {
        let execution_id = ids::execution_id(&request.delivery_id);
        let subject = command_subject(
            "workflows",
            Version::V0,
            "execution",
            execution_id.to_string(),
            "start",
        )?;
        let payload = json!({
            "name": request.name,
            "version": request.version,
            "execution_id": execution_id.to_string(),
            "input": request.input,
            "job_id": request.job_id,
            "correlation_id": request.correlation_id,
            "causation_id": request.causation_id,
        });
        let mut envelope = EventEnvelope::new(self.service.clone(), payload);
        envelope.id = ids::start_envelope_id(&request.delivery_id);
        envelope.correlation_id = Some(request.correlation_id);
        envelope.causation_id = Some(request.causation_id);

        // subscribe to the correlated reply before publishing
        let reply_subject = format!("workflows.v0.execution.{execution_id}.evt.reply");
        let mut replies = self.bus.client().subscribe(reply_subject).await?;
        self.bus
            .publish_command(&subject, &envelope, self.minter.as_ref())
            .await?;

        let reply = tokio::time::timeout(START_BOUND, async {
            use futures::StreamExt;
            replies.next().await
        })
        .await
        .map_err(|_| {
            format!(
                "the start reply timed out within {}s",
                START_BOUND.as_secs()
            )
        })?
        .ok_or_else(|| "the reply subscription ended".to_string())?;
        let reply: EventEnvelope<Value> = serde_json::from_slice(&reply.payload)?;
        if reply.payload["command_id"].as_str() != Some(envelope.id.to_string().as_str()) {
            return Err("the start reply does not correlate to the command".into());
        }
        if let Some(error) = reply.payload["outcome"]["Err"].as_str() {
            return Err(format!("the start was refused: {error}").into());
        }
        Ok(execution_id)
    }
}
