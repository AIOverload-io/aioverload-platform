//! Context management: keeps the model context within its limits.
//!
//! The session's history is the store's event log; [`replay`] turns it into
//! the provider-agnostic messages rig sends, and [`assemble`] bounds the
//! result: a token estimate per event ([`estimate_tokens`]), a context
//! budget from the configuration, and oldest-first truncation that always
//! keeps the system prompt and the turn's user message. Codex-style
//! compaction summaries are the deferred half of the plan's context
//! management: they need a model call over the evicted history, which
//! lands with the provider-call plumbing of a later round — truncation
//! alone is honest round 1, documented in the report.
//!
//! The replay mapping is deliberately one-to-one so every provider wire
//! stays valid:
//!
//! - a `tool_call` event becomes its own assistant message carrying the
//!   one requested call, followed by its `tool_result` event as one
//!   tool-results user message — the shape OpenAI-class and
//!   Anthropic-class providers both require (an assistant tool-call
//!   message must be answered by its results);
//! - text events become plain user/assistant messages.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use rig_core::completion::message::{AssistantContent, ToolCall as RigToolCall, ToolFunction};
use rig_core::completion::{Message, ToolDefinition};

use crate::session::{AgentMessage, SessionEvent, SessionEventData, ToolResult, UserMessage};
use crate::tools::ToolSpec;

/// One model request's assembled context: the system prompt, the history
/// as provider-agnostic messages, and the tools the model may call.
#[derive(Debug, Clone, Default)]
pub struct ModelContext {
    /// The system prompt, when the session has one.
    pub system: Option<String>,
    /// The history to send, oldest first; the last message is the turn's
    /// user message.
    pub history: Vec<Message>,
    /// The tools the model may call, from the session's declared tools
    /// resolved against the registry.
    pub tools: Vec<Arc<ToolDefinition>>,
    /// The estimated tokens of the assembled history (excluding tools).
    pub estimated_tokens: usize,
    /// How many history events were truncated to fit the budget.
    pub truncated: usize,
}

/// Rough token estimate: about four characters per token, the honest
/// round-1 accounting — providers report real counts only after a call.
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// The tool's model-facing definition: name, description, argument schema.
///
/// # Errors
///
/// Returns an error when the tool's name is empty — a catalog mistake
/// caught before any request carries it.
pub fn tool_definition(spec: &ToolSpec) -> SharedResult<ToolDefinition> {
    Ok(ToolDefinition::new(
        rig_core::message::ToolName::new(spec.name.clone())
            .map_err(|_| format!("the tool `{}` has an empty name", spec.name))?,
        spec.description.clone(),
        spec.input_schema.clone(),
    ))
}

/// Assembles one turn's context from the session's stored events: the
/// system prompt, the (truncated) history ending at the turn's user
/// message, and the declared tools.
///
/// Truncation drops oldest history events until the estimate fits the
/// budget, never the system prompt and never the turn's user message (the
/// last event) — a turn always sends at least what it is about.
///
/// # Errors
///
/// Returns an error when the session's stored event kinds do not match
/// their payloads — a data corruption surfaced, never guessed at.
pub fn assemble(
    system_prompt: &str,
    events: &[SessionEvent],
    tools: &[ToolSpec],
    budget_tokens: usize,
) -> SharedResult<ModelContext> {
    let system = (!system_prompt.trim().is_empty()).then(|| system_prompt.to_string());
    let mut truncated = 0;
    let mut history = replay(events)?;
    let mut estimated = history
        .iter()
        .map(|message| estimate_tokens(&message_text(message)))
        .sum();
    while estimated > budget_tokens && history.len() > 1 {
        // oldest first; the last message is the turn's user message and
        // always survives
        let evicted = history.remove(0);
        estimated -= estimate_tokens(&message_text(&evicted));
        truncated += 1;
    }
    Ok(ModelContext {
        system,
        history,
        tools: tools
            .iter()
            .map(tool_definition)
            .map(|definition| definition.map(std::sync::Arc::new))
            .collect::<SharedResult<_>>()?,
        estimated_tokens: estimated,
        truncated,
    })
}

/// Replays stored events into provider-agnostic messages, oldest first.
///
/// # Errors
///
/// Returns an error when an event kind does not match its payload.
pub fn replay(events: &[SessionEvent]) -> SharedResult<Vec<Message>> {
    let mut messages = Vec::with_capacity(events.len());
    for event in events {
        match &event.data {
            SessionEventData::Started(_) => {}
            SessionEventData::Message(UserMessage { content, .. }) => {
                messages.push(Message::user(content.clone()));
            }
            SessionEventData::AgentMessage(AgentMessage { content, .. }) => {
                messages.push(Message::assistant(content.clone()));
            }
            SessionEventData::ToolCall(call) => {
                let name = rig_core::message::ToolName::new(call.tool.clone())
                    .map_err(|_| "the tool call names an empty tool")?;
                let function = ToolFunction::parse(name, &call.arguments.to_string());
                messages.push(Message::Assistant(
                    rig_core::completion::message::AssistantMessage::new(vec![
                        AssistantContent::ToolCall(RigToolCall::new(
                            rig_core::message::CallId::from_wire(call.call_id.clone()),
                            function,
                        )),
                    ]),
                ));
            }
            SessionEventData::ToolResult(ToolResult {
                call_id,
                tool,
                output,
                ..
            }) => {
                let name = rig_core::message::ToolName::new(tool.clone())
                    .map_err(|_| "the tool result names an empty tool".to_string())?;
                let content = if output.is_empty() {
                    "(empty)".to_string()
                } else {
                    output.clone()
                };
                let result = RigToolCall::new(
                    rig_core::message::CallId::from_wire(call_id.clone()),
                    ToolFunction::new(name, serde_json::Value::Null),
                )
                .result(vec![rig_core::message::ToolResultContent::text(content)]);
                messages.push(Message::tool_results(vec![result]));
            }
            SessionEventData::Error(_) | SessionEventData::Exit(_) => {}
        }
    }
    Ok(messages)
}

/// A message's text, for the token estimate only — never sent anywhere.
fn message_text(message: &Message) -> String {
    match message {
        Message::System { content } => content.clone(),
        Message::User { content } => content
            .iter()
            .map(|part| match part {
                rig_core::message::UserContent::Text(text) => text.text.clone(),
                rig_core::message::UserContent::ToolResult(result) => result
                    .content
                    .iter()
                    .map(|item| item.to_text("image"))
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            })
            .collect(),
        Message::Assistant(assistant) => assistant.text(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn message_event(seq: u64, content: &str) -> SessionEvent {
        SessionEvent::new(SessionEventData::Message(UserMessage {
            session_id: Uuid::now_v7(),
            seq,
            at: Utc::now(),
            message_id: Uuid::now_v7(),
            content: content.to_string(),
        }))
    }

    fn tool_events(seq: u64) -> Vec<SessionEvent> {
        vec![
            SessionEvent::new(SessionEventData::ToolCall(ToolCall {
                session_id: Uuid::now_v7(),
                seq,
                at: Utc::now(),
                call_id: format!("call_{seq}"),
                tool: "echo".into(),
                arguments: serde_json::json!({"message": "hi"}),
            })),
            SessionEvent::new(SessionEventData::ToolResult(ToolResult {
                session_id: Uuid::now_v7(),
                seq: seq + 1,
                at: Utc::now(),
                call_id: format!("call_{seq}"),
                tool: "echo".into(),
                output: "hi".into(),
                is_error: false,
            })),
        ]
    }

    /// The replay maps the taxonomy onto provider-agnostic messages,
    /// tool-call pairs included — the shape every provider wire accepts.
    #[test]
    fn replay_maps_events_onto_messages() -> SharedResult<()> {
        let events = vec![
            message_event(1, "hello"),
            SessionEvent::new(SessionEventData::AgentMessage(AgentMessage {
                session_id: Uuid::now_v7(),
                seq: 2,
                at: Utc::now(),
                message_id: Uuid::now_v7(),
                content: "hi!".into(),
            })),
        ]
        .into_iter()
        .chain(tool_events(3))
        .chain(std::iter::once(message_event(6, "and again")))
        .collect::<Vec<_>>();
        let messages = replay(&events)?;
        assert_eq!(messages.len(), 5, "one message per replayable event");
        assert!(matches!(&messages[0], Message::User { .. }));
        assert!(matches!(&messages[1], Message::Assistant(_)));
        // the tool call is one assistant message, answered by one results
        // message
        assert!(matches!(&messages[2], Message::Assistant(a) if a.tool_calls().count() == 1));
        assert!(matches!(&messages[3], Message::User { .. }));
        assert!(matches!(&messages[4], Message::User { .. }));
        Ok(())
    }

    /// Truncation keeps the system prompt and the last message, and
    /// reports what it dropped.
    #[test]
    fn truncation_keeps_the_turn_and_the_system_prompt() -> SharedResult<()> {
        let mut events: Vec<SessionEvent> = Vec::new();
        for seq in 1..=10 {
            events.push(message_event(seq, &"word ".repeat(200)));
        }
        let context = assemble("you are a harness", &events, &[], 400)?;
        assert!(context.history.len() < 10, "the history was truncated");
        assert_eq!(context.truncated, 10 - context.history.len());
        assert!(matches!(context.history.last(), Some(Message::User { .. })));
        assert_eq!(context.system.as_deref(), Some("you are a harness"));
        assert!(
            context.estimated_tokens <= 400 + 60,
            "near the budget ({}), the last message never goes",
            context.estimated_tokens
        );
        Ok(())
    }

    /// A small history fits without truncation, and the empty system
    /// prompt stays absent.
    #[test]
    fn small_histories_fit_whole() -> SharedResult<()> {
        let events = vec![message_event(1, "hi")];
        let context = assemble("", &events, &[], 1_000)?;
        assert_eq!(context.truncated, 0);
        assert_eq!(context.history.len(), 1);
        assert!(context.system.is_none());
        Ok(())
    }

    /// The token estimate is the honest four-characters-per-token rough
    /// count, rounded up.
    #[test]
    fn token_estimates_are_rough_and_rounded_up() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens(&"x".repeat(400)), 100);
    }
}
