//! The action-effect client: how an `action` step reaches its connector
//! (ADR-0018 §4, ADR-0022 §6). The step publishes a guarded, journaled
//! command on `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`
//! — the connector segment scopes each connector to its own exact stream,
//! durable and transport ACLs — and waits for the correlated outcome event
//! on the effects stream.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::action::{action_completed_subject, action_invoke_subject};
use aioverload_events::bus::EventBus;
use aioverload_events::command::ProofMinter;
use aioverload_events::events::EventEnvelope;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::contracts::{ActionCommand, EffectOutcome};
use crate::definition::ActionSpec;
use crate::ids;

/// The effects stream (Limits retention): the correlated outcome events.
pub const EFFECTS_STREAM: &str = "WORKFLOWS_EFFECTS";
/// The outcome event subject filter the effects stream captures.
pub const EFFECTS_SUBJECTS: &str = "workflows.v0.action.*.*.evt.completed";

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
    /// The workflows store, receiving the terminal `emit:outcome` outbox row.
    pub store: crate::store::Store,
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
    /// The artifacts recorded on the run (the read face surfaces them);
    /// the change-set of ADR-0026 §3 rides here.
    #[serde(default)]
    pub artifacts: Vec<LauncherArtifactView>,
}

/// One artifact of the launcher run record, as the agent step reads it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct LauncherArtifactView {
    /// The artifact kind (`output-log`, `event-log`, `change-set`).
    pub kind: String,
    /// The object-store key of the artifact.
    pub uri: String,
}

impl LauncherRunView {
    /// Whether the run reached a terminal state.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self.status.as_str(), "succeeded" | "failed" | "stopped")
    }

    /// The change-set artifact's object-store key, when the run recorded
    /// one (ADR-0026 §3): surfaced from a `succeeded` record only — the
    /// launcher's collect-before-finish ordering makes the pair atomic.
    #[must_use]
    pub fn change_set_key(&self) -> Option<String> {
        if self.status != "succeeded" {
            return None;
        }
        self.artifacts
            .iter()
            .find(|artifact| artifact.kind == "change-set")
            .map(|artifact| artifact.uri.clone())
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

    /// Reads the last assistant text of a terminal run through the launcher's
    /// guarded output route (ADR-0022 §8) — the durable replay of the run's
    /// recorded events, never a direct harness access. Bounded to 1 MiB; the
    /// extracted text is capped at 8,000 chars. `None` when the launcher
    /// cannot answer or the run recorded no assistant text (the step record
    /// then omits `text`, and a `${…text}` template fails deterministically).
    pub async fn run_output_text(&self, run_id: Uuid) -> Option<String> {
        let response = self
            .http
            .get(format!("{}/v0/agents/{run_id}/output", self.base))
            .bearer_auth(&self.token)
            .send()
            .await;
        let mut response = match response {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(error = %error, %run_id, "the launcher output read failed; the step record omits the text");
                return None;
            }
        };
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), %run_id, "the launcher output read was refused; the step record omits the text");
            return None;
        }
        // the 1 MiB bound: read chunks until the cap, then stop
        let mut body: Vec<u8> = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let remaining = OUTPUT_READ_BOUND.saturating_sub(body.len());
                    if chunk.len() > remaining {
                        body.extend_from_slice(&chunk[..remaining]);
                        tracing::warn!(%run_id, "the run output exceeded the 1 MiB read bound; parsing the bounded prefix");
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(error = %error, %run_id, "the launcher output read failed mid-stream; the step record omits the text");
                    return None;
                }
            }
        }
        let text = last_assistant_text(&body);
        if text.is_none() {
            tracing::warn!(%run_id, "the terminal run recorded no assistant text; the step record omits it");
        }
        text
    }
}

/// The output read bound (ADR-0022 §8): 1 MiB of the event stream.
const OUTPUT_READ_BOUND: usize = 1024 * 1024;
/// The extracted assistant text cap (ADR-0022 §8): 8,000 chars.
const ASSISTANT_TEXT_CAP: usize = 8_000;

/// The last assistant text of a recorded run-event stream: the frames are
/// JSON objects (`{"seq": …, "event": {"kind": …, "data": …}}`) separated by
/// blank lines. Three recorded shapes carry assistant text: the canonical
/// `item.completed` with a nested `agent_message` item (the codex
/// vocabulary), the flat `item.completed` with `item_type: "agent_message"`
/// and a top-level `text` (the claude adapter), and the platform harness's
/// `agent_message` passthrough. A trailing partial frame (the read bound cut
/// it) is dropped.
///
/// `shortcut: ACP harnesses stream assistant text as `item.updated` chunks
/// (`agent_message_chunk`), which this parser does not reassemble — an ACP
/// run's captured text is the last completed item, not the streamed reply;
/// upgrade to chunk reassembly if an ACP harness becomes the triage driver.`
fn last_assistant_text(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let mut last: Option<String> = None;
    for frame in text.split("\n\n") {
        let frame = frame.trim();
        if frame.is_empty() {
            continue;
        }
        let Ok(event) = serde_json::from_str::<serde_json::Value>(frame) else {
            continue;
        };
        let data = &event["event"];
        let candidate = match data["kind"].as_str() {
            Some("item.completed")
                if data["data"]["item"]["type"].as_str() == Some("agent_message") =>
            {
                data["data"]["item"]["text"].as_str()
            }
            Some("item.completed")
                if data["data"]["item_type"].as_str() == Some("agent_message") =>
            {
                data["data"]["text"].as_str()
            }
            Some("agent_message") => data["data"]["content"].as_str(),
            _ => None,
        };
        if let Some(candidate) = candidate {
            last = Some(candidate.to_string());
        }
    }
    last.map(|text| text.chars().take(ASSISTANT_TEXT_CAP).collect())
}

/// Publishes the launcher run stop of ADR-0026 §7 for one derived run id —
/// the cancel operation's leg and the interpreter's terminal-failure leg
/// share it. Best-effort, honestly: a stop for a run that never existed is
/// a logged, harmless refusal at the launcher, and a publish failure is
/// warned, never fatal — a lost stop leaves the run to its natural finish
/// (the agent completes on its own) or to the launcher's next boot
/// reconciler, which closes what is still dangling then. The envelope id
/// is the deterministic derivation of the run id, so a re-driven cancel or
/// a replayed step republishes a stop the launcher's journal deduplicates.
pub async fn stop_run(deps: &EffectDeps, run_id: Uuid) {
    let subject = match aioverload_events::command::command_subject(
        "launcher",
        aioverload_events::subject::Version::V0,
        "run",
        run_id.to_string(),
        "stop",
    ) {
        Ok(subject) => subject,
        Err(error) => {
            tracing::warn!(error = %error, %run_id, "the run-stop subject does not build");
            return;
        }
    };
    // the stop payload is empty — the subject names the run
    let mut envelope = EventEnvelope::new("workflows-service", serde_json::json!({}));
    envelope.id = ids::run_stop_command_id(run_id);
    envelope.causation_id = Some(run_id);
    if let Err(error) = deps
        .bus
        .publish_command(&subject, &envelope, deps.minter.as_ref())
        .await
    {
        tracing::warn!(error = %error, %run_id, "the run stop could not be published; the run finishes naturally or is closed by the launcher's next boot reconciler");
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
    let subject = action_invoke_subject(&action.connector, step_execution_id)?;
    let payload = ActionCommand {
        step_execution_id,
        execution_id: execution_id.to_string(),
        step_id: step_id.to_string(),
        action: action.clone().into(),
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
    let filter = action_completed_subject(&action.connector, step_execution_id)?.to_string();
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

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: i64, kind: &str, data: serde_json::Value) -> String {
        serde_json::json!({ "seq": seq, "event": { "kind": kind, "data": data, "at": null } })
            .to_string()
    }

    #[test]
    fn the_last_assistant_text_wins_across_both_recorded_shapes() {
        let body = [
            frame(1, "thread.started", serde_json::json!({})),
            frame(
                2,
                "item.completed",
                serde_json::json!({
                    "item": { "type": "agent_message", "text": "first codex answer" }
                }),
            ),
            frame(
                3,
                "agent_message",
                serde_json::json!({ "content": "the ours answer" }),
            ),
            frame(
                4,
                "item.completed",
                serde_json::json!({
                    "item": { "type": "command_execution", "command": "ls" }
                }),
            ),
            frame(5, "exit", serde_json::json!({ "code": 0 })),
        ]
        .join("\n\n");
        assert_eq!(
            last_assistant_text(body.as_bytes()).as_deref(),
            Some("the ours answer")
        );
    }

    #[test]
    fn the_flat_claude_item_completed_shape_is_read() {
        let body = [
            frame(
                1,
                "item.completed",
                serde_json::json!({
                    "item_type": "agent_message", "text": "the claude answer"
                }),
            ),
            frame(2, "exit", serde_json::json!({ "code": 0 })),
        ]
        .join("\n\n");
        assert_eq!(
            last_assistant_text(body.as_bytes()).as_deref(),
            Some("the claude answer")
        );
    }

    #[test]
    fn no_assistant_text_reads_as_none() {
        let body = [
            frame(1, "turn.started", serde_json::json!({})),
            frame(2, "exit", serde_json::json!({ "code": 0 })),
        ]
        .join("\n\n");
        assert_eq!(last_assistant_text(body.as_bytes()), None);
        assert_eq!(last_assistant_text(b""), None);
        // a trailing partial frame (the read bound cut it) is dropped
        let mut truncated = frame(1, "agent_message", serde_json::json!({ "content": "kept" }));
        truncated.push_str("\n\n{\"seq\":2,\"event\":{\"kind\":\"agent_mes");
        assert_eq!(
            last_assistant_text(truncated.as_bytes()).as_deref(),
            Some("kept")
        );
    }

    #[test]
    fn the_text_is_capped_at_eight_thousand_chars() {
        let long = "x".repeat(9_000);
        let body = frame(1, "agent_message", serde_json::json!({ "content": long }));
        let text = last_assistant_text(body.as_bytes()).expect("a text");
        assert_eq!(text.chars().count(), 8_000);
    }
}
