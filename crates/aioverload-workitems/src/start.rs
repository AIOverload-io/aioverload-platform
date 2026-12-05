//! The workflows start client (ADR-0025 §5): how an assignment starts the
//! story-refinement workflow — the guarded, journaled NATS start command
//! with a fresh proof and a deterministic envelope id, awaited within a
//! bounded wait. The connectors `start.rs` pattern, pointed at workflows'
//! execution start face.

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

/// The workflows start client: the bus, the proof minter (the service's own
/// iam credential) and the service token (the delegation introspection
/// credential).
pub struct StartClient {
    /// The bus the start command rides.
    bus: EventBus,
    /// Mints the start command's proof.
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

    /// Starts the story-refinement workflow for one assignment: the guarded,
    /// journaled start command with the deterministic envelope id, awaited
    /// within [`START_BOUND`]. A redelivery re-publishes the *same* envelope,
    /// and the workflows journal deduplicates it.
    ///
    /// # Errors
    ///
    /// Returns an error when the publish fails, the reply does not correlate,
    /// the start is refused, or the reply times out.
    pub async fn start_refinement(
        &self,
        workflow: (String, u32),
        execution_id: Uuid,
        job_id: Uuid,
        correlation_id: Uuid,
        input: Value,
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
        });
        let mut envelope = EventEnvelope::new("workitems-service", payload);
        envelope.id = ids::start_envelope_id(execution_id);
        envelope.correlation_id = Some(correlation_id);
        envelope.causation_id = Some(correlation_id);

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
