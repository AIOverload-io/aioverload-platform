//! The action-effect client: how an `action` step reaches its connector
//! (ADR-0018 §4). The step publishes a guarded, journaled command on
//! `workflows.v0.action.<step_execution_id>.cmd.invoke` and waits for the
//! correlated outcome event on the effects stream. The terminal connector
//! is out of scope for this slice — the contract and the journal discipline
//! are the real boundary, and the first real connector must reprove
//! idempotence at assembly (ADR-0018 decision 7).

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::bus::EventBus;
use aioverload_events::command::{ProofMinter, command_subject};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::contracts::{ActionCommand, EffectOutcome};
use crate::definition::ActionSpec;
use crate::ids;

/// The effects stream (Limits retention): the correlated outcome events.
pub const EFFECTS_STREAM: &str = "WORKFLOWS_EFFECTS";
/// The outcome event subject filter the effects stream captures.
pub const EFFECTS_SUBJECTS: &str = "workflows.v0.action.*.evt.completed";

/// What the effect clients need: the bus, the proof minter (the service's
/// own IAM credential) and the launcher run reader (the agent step's
/// reconciliation against the authoritative run record).
pub struct EffectDeps {
    /// The NATS bus.
    pub bus: EventBus,
    /// Mints command proofs through IAM's `POST /v0/command-proofs`.
    pub minter: Arc<dyn ProofMinter>,
    /// Reads the launcher run record for the agent step's reconciliation.
    pub launcher: LauncherReader,
}

/// The launcher's run record as the agent step's reconciliation reads it —
/// the fields the terminal mapping needs, nothing more.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct LauncherRunView {
    /// The run's status (`launching`, `running`, `stopping`, `succeeded`,
    /// `failed`, `stopped`).
    pub status: String,
    /// The harness exit code, when the run reached an exit.
    pub exit_code: Option<i32>,
}

impl LauncherRunView {
    /// Whether the run reached a terminal state.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self.status.as_str(), "succeeded" | "failed" | "stopped")
    }
}

/// A small read client for the launcher's HTTP run face
/// (`GET /v0/agents/{id}`), authenticated with the service's own token — an
/// ordinary API token, never a command proof. Best-effort: an unreachable
/// launcher or an unknown run reads as `None`, and the agent step's bounded
/// event wait carries on.
pub struct LauncherReader {
    /// The launcher HTTP base URL.
    base: String,
    /// The service's own bearer token.
    token: String,
    /// The HTTP client.
    http: reqwest::Client,
}

impl LauncherReader {
    /// Builds the reader for a launcher at `base`, presenting `token`.
    #[must_use]
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Self {
        LauncherReader {
            base: base.into(),
            token: token.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Reads the run record, `None` when the run is unknown or the launcher
    /// cannot answer (the event wait carries on).
    pub async fn run(&self, run_id: Uuid) -> Option<LauncherRunView> {
        let response = self
            .http
            .get(format!("{}/v0/agents/{run_id}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(error = %error, %run_id, "the launcher run read failed; the event wait carries on");
                return None;
            }
        };
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return None;
        }
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), %run_id, "the launcher run read was refused; the event wait carries on");
            return None;
        }
        match response.json::<LauncherRunView>().await {
            Ok(view) => Some(view),
            Err(error) => {
                tracing::warn!(error = %error, %run_id, "the launcher run record did not parse; the event wait carries on");
                None
            }
        }
    }
}

/// Publishes the action command for one step and waits for its correlated
/// outcome, reading the effects stream from the beginning so a retried or
/// recovered attempt finds an outcome published while it was not listening.
///
/// The envelope id is the deterministic derivation of the step-execution id
/// (ADR-0016): an engine retry re-publishes the *same* envelope, and the
/// executor's journal — not the transport — is what deduplicates it.
///
/// # Errors
///
/// Returns an error when the publish fails or no outcome arrives within
/// `timeout` — both retryable by the engine.
pub async fn invoke_action(
    deps: &EffectDeps,
    execution_id: &str,
    step_id: &str,
    action: &ActionSpec,
    context: &Value,
    correlation_id: Uuid,
    timeout: Duration,
) -> SharedResult<EffectOutcome> {
    let step_execution_id = ids::step_execution_id(execution_id, step_id);
    let subject = command_subject(
        "workflows",
        Version::V0,
        "action",
        step_execution_id.to_string(),
        "invoke",
    )?;
    let payload = ActionCommand {
        step_execution_id,
        execution_id: execution_id.to_string(),
        step_id: step_id.to_string(),
        action: action.clone(),
        context: context.clone(),
    };
    let mut envelope = EventEnvelope::new("workflows-service", payload);
    envelope.id = ids::envelope_id(step_execution_id);
    envelope.correlation_id = Some(correlation_id);
    envelope.causation_id = Some(step_execution_id);
    deps.bus
        .publish_command(&subject, &envelope, deps.minter.as_ref())
        .await?;

    let jetstream = async_nats::jetstream::new(deps.bus.client().clone());
    let stream = jetstream
        .get_stream(EFFECTS_STREAM)
        .await
        .map_err(|e| format!("the effects stream is unreachable: {e}"))?;
    let filter = format!("workflows.v0.action.{step_execution_id}.evt.completed");
    let consumer = stream
        .create_consumer(async_nats::jetstream::consumer::pull::Config {
            filter_subject: filter.clone(),
            deliver_policy: async_nats::jetstream::consumer::DeliverPolicy::All,
            ack_policy: async_nats::jetstream::consumer::AckPolicy::None,
            ..Default::default()
        })
        .await
        .map_err(|e| format!("the outcome consumer failed: {e}"))?;
    let mut messages = consumer
        .messages()
        .await
        .map_err(|e| format!("the outcome read failed: {e}"))?;
    let message = tokio::time::timeout(timeout, futures::StreamExt::next(&mut messages))
        .await
        .map_err(|_| format!("no outcome for `{filter}` within {}s", timeout.as_secs()))?
        .ok_or_else(|| "the outcomes stream ended".to_string())?
        .map_err(|e| format!("the outcome read failed: {e}"))?;
    let envelope: EventEnvelope<EffectOutcome> = serde_json::from_slice(&message.payload)
        .map_err(|e| format!("the outcome envelope does not parse: {e}"))?;
    Ok(envelope.payload)
}
