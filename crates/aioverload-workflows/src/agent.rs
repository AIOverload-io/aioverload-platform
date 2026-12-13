//! The agent-step client: how an `agent` step delegates work to a launcher
//! Run (ADR-0017, ADR-0018 §2). The step publishes the launcher run face's
//! create command — carrying the workflow references `job_id`,
//! `workflow_execution_id` and `step_execution_id` — and drives the run to
//! its terminal state.
//!
//! The terminal semantics come from the run record, never from
//! create-accepted: the canonical `run.v0.completed` lifecycle event is the
//! fast path, but it is best-effort core NATS, so every attempt reconciles
//! against the launcher's authoritative run record (`GET /v0/agents/{id}`,
//! an ordinary service-token read, never a command proof) — a completion
//! that lands between attempts or during a workflows restart is recovered
//! there. The launcher accepts the three workflow coordinates on both its
//! create faces (ADR-0017); the real end-to-end path is proven in the
//! launcher's `workflow_acceptance` suite, and the workflows repo's own
//! scenarios cover the wire contract against a test double.

use std::time::Duration;

use aioverload_events::SharedResult;
use aioverload_events::command::command_subject;
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle::{RunCompleted, RunOutcome};
use aioverload_events::subject::Version;
use uuid::Uuid;

use crate::contracts::AgentRunCommand;
use crate::definition::AgentSpec;
use crate::ids;

/// The launcher run-face command stream (WorkQueue retention), owned by the
/// launcher in production.
pub const LAUNCHER_COMMAND_STREAM: &str = "LAUNCHER_CMD";
/// The outcome of an agent step: the run's completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOutcome {
    /// The launcher run id (the deterministic step-execution derivation).
    pub run_id: Uuid,
    /// How the run ended.
    pub outcome: RunOutcome,
    /// The harness exit code, when provided.
    pub exit_code: Option<i32>,
    /// The last assistant text of the run, read through the launcher's
    /// guarded output route after the terminal reconciliation (ADR-0022 §8);
    /// `None` when the run recorded none.
    pub text: Option<String>,
    /// The change-set artifact's object-store key, when the succeeded run
    /// recorded one (ADR-0026 §3) — the key, never the bytes.
    pub change_set_key: Option<String>,
}

/// Runs one agent step: publish the create command, await the correlated
/// reply, then await the run's completion event.
///
/// The run id is the deterministic step-execution derivation, and the
/// envelope id its own derivation (ADR-0016): an engine retry re-publishes
/// the *same* envelope, and the launcher's journal — not the transport —
/// deduplicates it; a redelivery republishes the recorded reply.
///
/// # Errors
///
/// Returns an error when the publish fails, the reply refuses the run, or
/// no completion arrives within `timeout` — the publish and the waits are
/// retryable by the engine; a refusal is deterministic.
#[allow(clippy::too_many_arguments)]
pub async fn run_agent(
    deps: &crate::effects::EffectDeps,
    agent: &AgentSpec,
    job_id: Option<Uuid>,
    execution_id: &str,
    workflow_execution_id: Uuid,
    step_id: &str,
    correlation_id: Uuid,
    timeout: Duration,
    initiator_id: Option<Uuid>,
) -> SharedResult<AgentOutcome> {
    let step_execution_id = ids::step_execution_id(execution_id, step_id);
    let run_id = step_execution_id;
    let subject = command_subject("launcher", Version::V0, "run", run_id.to_string(), "create")?;
    let payload = AgentRunCommand {
        harness: agent.harness.clone(),
        prompt: agent.prompt.clone(),
        profile: agent.profile.clone(),
        workspace: agent.workspace.clone(),
        job_id,
        workflow_execution_id,
        step_execution_id,
        initiator_id,
    };
    let mut envelope = EventEnvelope::new("workflows-service", payload);
    envelope.id = ids::envelope_id(step_execution_id);
    envelope.correlation_id = Some(correlation_id);
    envelope.causation_id = Some(step_execution_id);

    // Subscribe to the completion event before publishing (a live core NATS
    // subscription on the subject the launcher's outbox relay publishes to
    // JetStream; the run record stays the source of truth). The terminal
    // semantics come from the run's completion, never from create-accepted;
    // a refusal or a lost create surfaces as no completion, an honest
    // retryable timeout.
    let mut completions = deps
        .bus
        .client()
        .subscribe("run.v0.completed")
        .await
        .map_err(|e| format!("the completion subscription failed: {e}"))?;
    deps.bus
        .publish_command(&subject, &envelope, deps.minter.as_ref())
        .await?;

    // The completion: the canonical lifecycle event is the fast path, but
    // this live core NATS subscription only sees publishes made while it is
    // connected — a completion during a workflows restart is missed. The
    // launcher's run record is authoritative, so every attempt reconciles
    // against it (an ordinary service-token read, never a command proof):
    // after the deterministic create is republished, and again whenever the
    // bounded event wait expires, the run record is read and a terminal
    // record ends the step.
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(view) = deps.launcher.run(run_id).await
            && let Some(outcome) = terminal_outcome(run_id, &view)
        {
            return finish(deps, outcome).await;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "run `{run_id}` did not complete within {}s",
                timeout.as_secs()
            )
            .into());
        }
        // Wait for the completion event in bounded slices, reconciling
        // against the run record between slices.
        let slice = remaining.min(std::time::Duration::from_secs(1));
        match tokio::time::timeout(slice, futures::StreamExt::next(&mut completions)).await {
            Ok(Some(message)) => {
                if let Ok(envelope) =
                    serde_json::from_slice::<EventEnvelope<RunCompleted>>(&message.payload)
                    && envelope.payload.run_id == run_id
                {
                    return finish(
                        deps,
                        AgentOutcome {
                            run_id,
                            outcome: envelope.payload.outcome,
                            exit_code: envelope.payload.exit_code,
                            text: None,
                            change_set_key: None,
                        },
                    )
                    .await;
                }
            }
            Ok(None) => return Err("the completion subscription ended".to_string().into()),
            Err(_elapsed) => { /* the slice expired: reconcile again */ }
        }
    }
}

/// Attaches the run's last assistant text to a terminal outcome (ADR-0022
/// §8): the guarded output read replays the stored events of the terminal
/// run; a run without assistant text completes with `text: None`. A
/// succeeded run's change-set key comes from the run record (ADR-0026 §3):
/// the reconciliation path already holds it; the completion-event fast path
/// re-reads the record once — the launcher's collect-before-finish ordering
/// guarantees the artifact is recorded by the time `succeeded` is visible.
async fn finish(
    deps: &crate::effects::EffectDeps,
    mut outcome: AgentOutcome,
) -> SharedResult<AgentOutcome> {
    outcome.text = deps.launcher.run_output_text(outcome.run_id).await;
    if outcome.outcome == RunOutcome::Succeeded
        && outcome.change_set_key.is_none()
        && let Some(view) = deps.launcher.run(outcome.run_id).await
    {
        outcome.change_set_key = view.change_set_key();
    }
    Ok(outcome)
}

/// Maps a terminal run record to the agent outcome; `None` while the run is
/// still in flight.
fn terminal_outcome(run_id: Uuid, view: &crate::effects::LauncherRunView) -> Option<AgentOutcome> {
    if !view.is_terminal() {
        return None;
    }
    let outcome = if view.status == "succeeded" {
        RunOutcome::Succeeded
    } else {
        RunOutcome::Failed
    };
    Some(AgentOutcome {
        run_id,
        outcome,
        exit_code: view.exit_code,
        text: None,
        change_set_key: view.change_set_key(),
    })
}
