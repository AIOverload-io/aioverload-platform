//! The agent loop: the core cycle a harness actually is — call the model,
//! parse tool calls, gate each through permissions, execute, feed the
//! observations back, until the model answers.
//!
//! One turn is a small, explicit state machine, driven by
//! [`run_turn`]:
//!
//! ```text
//!            ┌────────────────┐
//!   message ─►  AwaitingModel  │ assemble the context, stream the model
//!            └───────┬────────┘
//!                    │ items
//!        ┌───────────┴────────────┐ tool calls        text only
//!        ▼                        ▼
//!   ToolRound               AgentAnswer ──► exit("answered")
//!   gate → execute → results
//!        │  (a gate denial is an error result fed back to the model,
//!        │   never a broken turn)
//!        └──────► AwaitingModel
//! ```
//!
//! Every item the loop produces is a session event in the codex taxonomy
//! (ADR-0011): the user `message`, each `tool_call` and its
//! `tool_result`, the `agent_message`, the `error`, and the closing
//! `exit` — recorded once through [`SessionEvents`]
//! (store, bus, rollout log) and broadcast live to the turn's
//! subscribers. Cancellation is honored at the loop's safe points —
//! during the model stream, between tool executions, and while an MCP
//! tool call waits on its server — and lands as `exit("stopped")`, so a
//! stopped turn replays honestly.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use aioverload_iam::principal::Principal;
use aioverload_shared::SharedResult;

use crate::permissions::ToolGate;
use crate::providers::{CompletionProvider, ModelRequest};
use crate::session::{
    AgentMessage, EventAppend, QuotaLimit, SessionError, SessionEvent, SessionEventData,
    SessionEvents, SessionRecord, SessionStore, ToolCall, ToolResult, TurnExit, UserMessage,
};
use crate::tools::ToolRegistry;
use crate::{context, session::SOURCE};

/// One turn's limits, from the configuration.
#[derive(Debug, Clone, Copy)]
pub struct TurnLimits {
    /// The maximum number of model round-trips one turn may take.
    pub max_turn_steps: u32,
    /// The context budget in estimated tokens.
    pub max_context_tokens: usize,
}

/// Everything one turn needs, resolved once before it starts.
#[derive(Clone)]
pub struct TurnContext {
    /// The session the turn belongs to.
    pub session: SessionRecord,
    /// The acting principal — the guard-verified caller; every tool
    /// call is decided for it.
    pub principal: Principal,
    /// The session's connected provider.
    pub provider: Arc<dyn CompletionProvider>,
    /// The caller's verified bearer token, in memory only: the sandbox
    /// tools present it to the sandbox daemon, which decides with the
    /// caller's own authority. `None` outside the guarded HTTP face.
    pub bearer: Option<crate::guard::VerifiedBearer>,
    /// The tool registry (catalog plus MCP bridges).
    pub registry: Arc<ToolRegistry>,
    /// The Cedar gate over every tool call.
    pub gate: ToolGate,
    /// The one door every event goes through.
    pub events: Arc<SessionEvents>,
    /// The turn's limits.
    pub limits: TurnLimits,
    /// The live subscribers of this turn.
    pub live: tokio::sync::broadcast::Sender<Arc<SessionEvent>>,
}

/// Why a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnOutcome {
    /// The model answered with text.
    Answered,
    /// A stop request cancelled the turn at a safe point.
    Stopped,
    /// The turn failed: the provider stream errored, the step budget
    /// ran out, or the session's event quota refused an event. The error
    /// event was recorded before the exit.
    Errored,
}

impl TurnOutcome {
    /// The exit reason of the taxonomy's `exit` event.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            TurnOutcome::Answered => "answered",
            TurnOutcome::Stopped => "stopped",
            TurnOutcome::Errored => "error",
        }
    }
}

/// One turn's message, as the API hands it in.
#[derive(Debug, Clone)]
pub struct TurnMessage {
    /// The message id — also the turn id.
    pub message_id: Uuid,
    /// The message text.
    pub content: String,
}

/// Runs one turn of the state machine to its exit event.
///
/// # Errors
///
/// Returns an error only for store failures (the durable event append);
/// provider and tool failures become recorded `error` results and events,
/// so the turn ends honestly rather than aborting half-recorded. A quota
/// refusal (ADR-0027 §6) is neither: the turn aborts through the recorded
/// `error`/`exit` pair — both exempt from the count/byte quota — and ends
/// `Errored`, the explicit error the caller surfaces.
pub async fn run_turn(
    context: TurnContext,
    message: TurnMessage,
    cancel: CancellationToken,
) -> SharedResult<TurnOutcome> {
    let session_id = context.session.id;
    let store = context.events.store().clone();
    // the turn's clock: its line reports how long the whole turn took
    let started = std::time::Instant::now();

    // The user message opens the turn — unless the session's event quota
    // is already spent: the turn aborts before the first model round-trip.
    let outcome = match context
        .events
        .record(SessionEvent::new(SessionEventData::Message(UserMessage {
            session_id,
            seq: 0, // the store assigns the real sequence
            at: chrono::Utc::now(),
            message_id: message.message_id,
            content: message.content,
        })))
        .await?
    {
        EventAppend::Appended(user_event) => {
            broadcast(&context, &user_event).await;
            turn_cycle(&context, &store, &cancel).await
        }
        EventAppend::RefusedQuota(limit) => record_error(&context, &quota_message(limit)).await,
    };

    // per-message detail: the turn ended, how, and how long it took. There is no
    // turn index; the turn's id is the message that opened it. The line comes
    // before the exit event is recorded, so a refused exit still closes the
    // turn in the log — the duration is measured to here
    aioverload_shared::tracing::debug!(
        session = %session_id,
        turn = %message.message_id,
        outcome = outcome.reason(),
        duration_ms = started.elapsed().as_secs_f64() * 1000.0,
        "the turn ended"
    );

    // The exit event closes the turn, whatever happened — its kind is
    // exempt from the count/byte quota, so the ending always records.
    match context
        .events
        .record(SessionEvent::new(SessionEventData::Exit(TurnExit {
            session_id,
            seq: 0,
            at: chrono::Utc::now(),
            turn_id: message.message_id,
            reason: outcome.reason().to_string(),
        })))
        .await?
    {
        EventAppend::Appended(exit) => broadcast(&context, &exit).await,
        // only the payload cap can refuse an exempt kind — and an exit
        // payload is a reason string, so this is a store-level honesty
        // failure, surfaced rather than guessed at
        EventAppend::RefusedQuota(limit) => {
            return Err(format!(
                "the turn's exit event was refused: {}",
                quota_message(limit)
            )
            .into());
        }
    }
    Ok(outcome)
}

/// The explicit error a quota refusal aborts the turn with (ADR-0027 §6).
fn quota_message(limit: QuotaLimit) -> String {
    format!("session event quota exceeded ({})", limit.config_key())
}

/// The cycle itself: model rounds until the model answers, the budget
/// runs out, or the turn is stopped.
async fn turn_cycle(
    context: &TurnContext,
    store: &SessionStore,
    cancel: &CancellationToken,
) -> TurnOutcome {
    for _step in 0..context.limits.max_turn_steps {
        if cancel.is_cancelled() {
            return TurnOutcome::Stopped;
        }
        // Assemble the context from the durable history.
        let history = match store.list_events(context.session.id).await {
            Ok(history) => history,
            Err(error) => {
                return record_error(
                    context,
                    &format!("the session history could not be read: {error}"),
                )
                .await;
            }
        };
        let tools = match context
            .registry
            .resolve_session_tools(&context.session.tools)
        {
            Ok(tools) => tools,
            Err(error) => return record_error(context, &error.to_string()).await,
        };
        let assembled = match context::assemble(
            &context.session.system_prompt,
            &history,
            &tools,
            context.limits.max_context_tokens,
        ) {
            Ok(assembled) => assembled,
            Err(error) => return record_error(context, &error.to_string()).await,
        };
        if assembled.truncated > 0 {
            aioverload_shared::tracing::debug!(
                session = %context.session.id,
                truncated = assembled.truncated,
                estimated_tokens = assembled.estimated_tokens,
                "the context was truncated to fit the budget"
            );
        }

        // Stream the model.
        let request = ModelRequest {
            system: assembled.system,
            history: assembled.history,
            tools: assembled.tools,
            temperature: None,
            max_tokens: None,
        };
        let stream = match context.provider.complete(request).await {
            Ok(stream) => stream,
            Err(error) => return record_error(context, &error.to_string()).await,
        };

        // Consume the stream: text blocks and tool calls, with the stop
        // request honored mid-stream.
        let (text, calls) = match consume(stream, cancel).await {
            Ok(consumed) => consumed,
            Err(Consumed::Stopped) => return TurnOutcome::Stopped,
            Err(Consumed::Failed(error)) => {
                return record_error(context, &error).await;
            }
        };

        if calls.is_empty() {
            // The model answered: one agent message ends the turn.
            if !text.is_empty() {
                match context
                    .events
                    .record(SessionEvent::new(SessionEventData::AgentMessage(
                        AgentMessage {
                            session_id: context.session.id,
                            seq: 0,
                            at: chrono::Utc::now(),
                            message_id: Uuid::now_v7(),
                            content: text,
                        },
                    )))
                    .await
                {
                    Ok(EventAppend::Appended(agent)) => broadcast(context, &agent).await,
                    Ok(EventAppend::RefusedQuota(limit)) => {
                        return record_error(context, &quota_message(limit)).await;
                    }
                    Err(_) => {}
                }
            }
            return TurnOutcome::Answered;
        }

        // Tool round: gate, execute, record; denials are error results
        // fed back to the model — the turn continues.
        for call in calls {
            if cancel.is_cancelled() {
                return TurnOutcome::Stopped;
            }
            let call_event = context
                .events
                .record(SessionEvent::new(SessionEventData::ToolCall(ToolCall {
                    session_id: context.session.id,
                    seq: 0,
                    at: chrono::Utc::now(),
                    call_id: call.id.clone(),
                    tool: call.name.clone(),
                    arguments: call.arguments.clone(),
                })))
                .await;
            match call_event {
                Ok(EventAppend::Appended(call_event)) => broadcast(context, &call_event).await,
                Ok(EventAppend::RefusedQuota(limit)) => {
                    return record_error(context, &quota_message(limit)).await;
                }
                Err(_) => {}
            }

            // Every tool call is a Cedar decision.
            let tool_started = std::time::Instant::now();
            let output = match context.registry.catalog().entry(&call.name) {
                Some(spec) => {
                    let verdict = context
                        .gate
                        .check(&context.principal, spec, context.session.id)
                        .await;
                    if verdict.allowed {
                        context
                            .registry
                            .call(
                                spec,
                                &call.arguments,
                                cancel,
                                context.session.env_id,
                                context.bearer.as_ref(),
                            )
                            .await
                    } else {
                        crate::tools::ToolOutput::error(format!(
                            "the tool call was denied: {reason}",
                            reason = verdict.reason
                        ))
                    }
                }
                None => {
                    let verdict = context
                        .gate
                        .deny_unknown(&context.principal, &call.name, context.session.id)
                        .await;
                    crate::tools::ToolOutput::error(verdict.reason)
                }
            };

            // per-step detail: which tool ran, how long, and whether it failed.
            // The arguments and the output never leave the session store
            aioverload_shared::tracing::debug!(
                session = %context.session.id,
                tool = %call.name,
                outcome = if output.is_error { "error" } else { "ok" },
                duration_ms = tool_started.elapsed().as_secs_f64() * 1000.0,
                "the tool execution ended"
            );
            let result = context
                .events
                .record(SessionEvent::new(SessionEventData::ToolResult(
                    ToolResult {
                        session_id: context.session.id,
                        seq: 0,
                        at: chrono::Utc::now(),
                        call_id: call.id.clone(),
                        tool: call.name.clone(),
                        output: output.output,
                        is_error: output.is_error,
                    },
                )))
                .await;
            match result {
                Ok(EventAppend::Appended(result)) => broadcast(context, &result).await,
                Ok(EventAppend::RefusedQuota(limit)) => {
                    return record_error(context, &quota_message(limit)).await;
                }
                Err(_) => {}
            }
        }
    }
    record_error(
        context,
        &format!(
            "the turn exceeded its budget of {} model round-trips",
            context.limits.max_turn_steps
        ),
    )
    .await
}

/// How a model stream ended badly.
enum Consumed {
    /// A stop request landed mid-stream.
    Stopped,
    /// The stream failed.
    Failed(String),
}

/// Consumes one model stream into its text and tool calls, watching the
/// cancellation token; the stream is dropped on stop — the honest
/// mid-model cancellation.
async fn consume(
    mut stream: crate::providers::ModelStream,
    cancel: &CancellationToken,
) -> Result<(String, Vec<crate::providers::ModelToolCall>), Consumed> {
    use futures::StreamExt;
    let mut text = String::new();
    let mut calls = Vec::new();
    loop {
        let next = stream.next();
        tokio::select! {
            _ = cancel.cancelled() => return Err(Consumed::Stopped),
            item = next => {
                match item {
                    Some(Ok(crate::providers::ModelItem::Text(fragment))) => text.push_str(&fragment),
                    Some(Ok(crate::providers::ModelItem::ToolCall(call))) => calls.push(call),
                    Some(Ok(crate::providers::ModelItem::Done(_))) => return Ok((text, calls)),
                    Some(Err(error)) => return Err(Consumed::Failed(error.to_string())),
                    None => return Ok((text, calls)),
                }
            }
        }
    }
}

/// Records one error event and returns the errored outcome.
async fn record_error(context: &TurnContext, message: &str) -> TurnOutcome {
    match context
        .events
        .record(SessionEvent::new(SessionEventData::Error(SessionError {
            session_id: context.session.id,
            seq: 0,
            at: chrono::Utc::now(),
            message: message.to_string(),
        })))
        .await
    {
        Ok(EventAppend::Appended(error)) => broadcast(context, &error).await,
        // the error kind is exempt from the count/byte quota, so only a
        // payload-cap refusal or a store failure leaves the turn's ending
        // to the exit event alone
        Ok(EventAppend::RefusedQuota(_)) | Err(_) => {}
    }
    TurnOutcome::Errored
}

/// Broadcasts one recorded event to the turn's live subscribers.
async fn broadcast(context: &TurnContext, event: &SessionEvent) {
    let _ = context.live.send(Arc::new(event.clone()));
}

/// The active turns of one daemon: the cancellation token and the live
/// broadcast per session, so the stop route and the event streams can
/// find the running turn.
#[derive(Default, Clone)]
pub struct TurnHub {
    turns: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<Uuid, TurnHandle>>>,
}

/// One active turn's handles.
#[derive(Clone, Debug)]
pub struct TurnHandle {
    /// Cancels the turn at its next safe point.
    pub cancel: CancellationToken,
    /// The turn's live event broadcast.
    pub live: tokio::sync::broadcast::Sender<Arc<SessionEvent>>,
}

impl TurnHub {
    /// An empty hub.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one running turn — the check-and-insert under one
    /// lock, so two senders racing one session cannot both register:
    /// exactly one wins, the loser's `Err` carries the running turn's
    /// handle, and no running turn is overwritten or stranded.
    ///
    /// # Errors
    ///
    /// Returns the running turn's handle when the session already has
    /// one — the caller answers `409 Conflict` and the running turn
    /// keeps its handles.
    pub fn try_register(&self, session_id: Uuid, handle: TurnHandle) -> Result<(), TurnHandle> {
        let mut turns = self.turns.lock().expect("the turn registry lock");
        if let Some(existing) = turns.get(&session_id) {
            return Err(existing.clone());
        }
        turns.insert(session_id, handle);
        Ok(())
    }

    /// Removes one finished turn.
    pub fn remove(&self, session_id: Uuid) {
        self.turns
            .lock()
            .expect("the turn registry lock")
            .remove(&session_id);
    }

    /// The active turn of one session, when there is one.
    #[must_use]
    pub fn active(&self, session_id: Uuid) -> Option<TurnHandle> {
        self.turns
            .lock()
            .expect("the turn registry lock")
            .get(&session_id)
            .cloned()
    }

    /// Cancels one session's running turn; whether there was one.
    pub fn stop(&self, session_id: Uuid) -> bool {
        let found = self.active(session_id);
        if let Some(handle) = found {
            handle.cancel.cancel();
            true
        } else {
            false
        }
    }
}

/// The source name the loop attributes broadcast events with — the same
/// constant the events module publishes under.
#[must_use]
pub fn source() -> &'static str {
    SOURCE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The outcomes name the taxonomy's exit reasons.
    #[test]
    fn outcomes_name_the_exit_reasons() {
        assert_eq!(TurnOutcome::Answered.reason(), "answered");
        assert_eq!(TurnOutcome::Stopped.reason(), "stopped");
        assert_eq!(TurnOutcome::Errored.reason(), "error");
    }

    /// The hub: register, find, stop, remove.
    #[tokio::test]
    async fn the_hub_tracks_running_turns() {
        let hub = TurnHub::new();
        let session = Uuid::now_v7();
        assert!(hub.active(session).is_none());
        assert!(!hub.stop(session), "stopping without a turn is a no-op");

        let (live, _receiver) = tokio::sync::broadcast::channel(16);
        let cancel = CancellationToken::new();
        hub.try_register(
            session,
            TurnHandle {
                cancel: cancel.clone(),
                live: live.clone(),
            },
        )
        .expect("the first registration wins");
        assert!(hub.active(session).is_some());
        assert!(hub.stop(session));
        assert!(cancel.is_cancelled(), "the stop reached the token");

        hub.remove(session);
        assert!(hub.active(session).is_none());
    }

    /// The message route's registration race, provoked directly: two
    /// senders race one session under a barrier — exactly one turn
    /// registers, the loser hears whose turn is running (and can point
    /// its 409 at the live turn), the stop request still reaches the
    /// winner, and the hub takes the next turn once it finished: no turn
    /// is overwritten, none is stranded.
    #[tokio::test]
    async fn racing_turn_registrations_keep_every_turn() {
        let hub = TurnHub::new();
        let session = Uuid::now_v7();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let race = {
            let hub = hub.clone();
            move || {
                let hub = hub.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    let (live, _receiver) = tokio::sync::broadcast::channel(16);
                    let handle = TurnHandle {
                        cancel: CancellationToken::new(),
                        live,
                    };
                    barrier.wait().await;
                    hub.try_register(session, handle)
                })
            }
        };
        let first = race();
        let second = race();
        let results = [first.await.unwrap(), second.await.unwrap()];
        let wins = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(
            wins, 1,
            "exactly one of the two racing turns registers: {results:?}"
        );

        // the loser learned the winner's handles: the live turn survives
        // the race, and the stop request reaches the very token the
        // loser's refusal named — before the fix the second registration
        // silently evicted the first turn's handles
        let refused = results
            .iter()
            .find_map(|result| result.as_ref().err())
            .expect("one sender was refused with the running handle");
        assert!(hub.stop(session), "the winning turn answers to stop");
        assert!(
            refused.cancel.is_cancelled(),
            "the refused sender held the running turn's token"
        );

        // the winner's removal frees the session: the next turn
        // registers, so no turn is stranded by the race either
        hub.remove(session);
        let (live, _receiver) = tokio::sync::broadcast::channel(16);
        hub.try_register(
            session,
            TurnHandle {
                cancel: CancellationToken::new(),
                live,
            },
        )
        .expect("the session takes its next turn once the winner finished");
    }
}
