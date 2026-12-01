//! All hosted and local model APIs through the open-source rig crate:
//! Mistral, OpenAI-compatible endpoints, Anthropic, Ollama — one
//! integration, every provider (ADR-0011).
//!
//! [`RigProvider`] is the only code in this crate that talks to a model
//! API. It resolves the session's `vendor/model` reference through rig's
//! builtin catalog — the models.dev-derived registry of vendors, dialects
//! and presets — with the credential and base URL the model profile
//! resolved, and streams the reply: rig's stream events are consumed as
//! they arrive (real streaming: the first token is processed the moment
//! it lands), folded into the loop's [`ModelItem`] vocabulary — one item
//! per completed provider part, then the usage from the reply's fold.
//!
//! The request mapping ([`build_request`]) is a pure function, pinned by
//! unit tests without any model handle; the provider behavior is
//! config-time — which vendor, which model, which key. Tests never touch
//! this module's network half — they drive the loop through the
//! [`ScriptedProvider`](super::ScriptedProvider), and no model call
//! happens in CI.

use futures::StreamExt;

use aioverload_shared::SharedResult;
use rig_core::DynModel;
use rig_core::catalog::Catalog;
use rig_core::completion::message::AssistantContent;
use rig_core::completion::{CompletionRequest, CompletionResponse};
use rig_core::operation::Completion as CompletionOperation;
use rig_core::providers::registry::ConnectOptions;
use rig_core::streaming::{Item as StreamItem, StreamEvent};

use super::{ModelFuture, ModelItem, ModelRequest, ModelStream, ModelToolCall, TokenUsage};

/// One connected rig model, streaming completions.
#[derive(Clone)]
pub struct RigProvider {
    model: DynModel<CompletionOperation>,
    reference: String,
}

impl RigProvider {
    /// Connects one model by its rig catalog reference (`vendor/model`),
    /// with an optional API key and base URL override. The reference
    /// resolves through rig's builtin catalog; an unknown vendor or a
    /// missing credential is an error here, at session start — never
    /// mid-turn.
    ///
    /// # Errors
    ///
    /// Returns rig's connection error, made honest: it names the
    /// reference and what was missing.
    pub async fn connect(
        reference: &str,
        api_key: Option<String>,
        base_url: Option<String>,
    ) -> SharedResult<Self> {
        let mut options = ConnectOptions::new();
        if let Some(key) = api_key {
            options = options.api_key(key);
        }
        if let Some(url) = base_url {
            options = options.base_url(url);
        }
        let model = Catalog::builtin()
            .connect_with(reference, options)
            .map_err(|e| format!("failed to connect the model `{reference}`: {e}"))?;
        Ok(RigProvider {
            model,
            reference: reference.to_string(),
        })
    }

    /// The reference this provider connected with, for logs.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }
}

/// Builds the rig request from the loop's vocabulary: the history with
/// the turn's prompt last, the system prompt ahead of it, the tools and
/// generation options attached.
///
/// # Errors
///
/// Returns an error when the request carries no prompt — a loop bug
/// caught before any wire sees it.
pub fn build_request(request: ModelRequest) -> SharedResult<CompletionRequest> {
    let Some(prompt) = request.history.last() else {
        return Err("the completion request carries no prompt".into());
    };
    let mut built = CompletionRequest::new(prompt.clone());
    if request.history.len() > 1 {
        let prior = &request.history[..request.history.len() - 1];
        built = built.messages(prior.iter().cloned());
    }
    if let Some(system) = &request.system {
        built = built.preamble(system.clone());
    }
    if !request.tools.is_empty() {
        built = built.tools(request.tools.iter().cloned());
    }
    if let Some(temperature) = request.temperature {
        built = built.temperature(temperature);
    }
    if let Some(max_tokens) = request.max_tokens {
        built = built.max_tokens(max_tokens);
    }
    Ok(built)
}

impl super::CompletionProvider for RigProvider {
    fn complete(&self, request: ModelRequest) -> ModelFuture {
        let model = self.model.clone();
        let reference = self.reference.clone();
        Box::pin(async move {
            let built = build_request(request)?;
            let streamed = model
                .stream(built)
                .map_err(|e| format!("the model `{reference}` refused the request: {e}"))?;
            // Consume rig's stream here, folding its events into the loop's
            // items: the spawn owns the stream, the channel carries the fold.
            let (sender, receiver) = futures::channel::mpsc::unbounded();
            tokio::spawn(async move {
                let mut streamed = streamed;
                while let Some(item) = streamed.next().await {
                    let event = match item {
                        Ok(StreamItem::Event(event)) => event,
                        Ok(StreamItem::Unknown(_)) => continue,
                        Err(error) => {
                            // the stream failed mid-flight: surface the error
                            // and whatever the fold still assembled
                            let partial = streamed.partial();
                            if let Some(text) = partial_text(&partial) {
                                let _ = sender.unbounded_send(Ok(ModelItem::Text(text)));
                            }
                            let _ = sender
                                .unbounded_send(Err(
                                    format!("the model stream failed: {error}").into()
                                ));
                            return;
                        }
                    };
                    if let Some(item) = fold_event(event)
                        && sender.unbounded_send(Ok(item)).is_err()
                    {
                        return;
                    }
                }
                // the stream ended: the reply's fold holds the usage
                match streamed.finish().await {
                    Ok(response) => {
                        let usage = TokenUsage {
                            input_tokens: response.usage.input_tokens,
                            output_tokens: response.usage.output_tokens,
                        };
                        let _ = sender.unbounded_send(Ok(ModelItem::Done(usage)));
                    }
                    Err(error) => {
                        let _ = sender.unbounded_send(Err(format!(
                            "the model reply could not be finished: {error}"
                        )
                        .into()));
                    }
                }
            });
            Ok(Box::pin(receiver) as ModelStream)
        })
    }
}

/// Folds one rig stream event into the loop's vocabulary. The parts that
/// matter end here: a text part's finalized text, a tool call part's
/// id, name and arguments. Start and delta events stream by — the loop's
/// taxonomy records completed items.
fn fold_event(event: StreamEvent) -> Option<ModelItem> {
    match event {
        StreamEvent::End { content, .. } => match content {
            AssistantContent::Text(text) => {
                (!text.text.is_empty()).then(|| ModelItem::Text(text.text))
            }
            AssistantContent::ToolCall(call) => Some(ModelItem::ToolCall(ModelToolCall {
                id: call.id.wire().to_string(),
                name: call.function.name.to_string(),
                arguments: serde_json::Value::Object(call.function.arguments),
            })),
            _ => None,
        },
        _ => None,
    }
}

/// The text of a partially-assembled reply, for honest mid-flight errors.
fn partial_text(response: &CompletionResponse) -> Option<String> {
    let text = response
        .choice
        .iter()
        .filter_map(AssistantContent::as_text)
        .collect::<String>();
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rig_core::completion::message::{
        AssistantMessage, Message, ToolCall as RigToolCall, ToolFunction,
    };
    use rig_core::message::{CallId, ToolName};
    use rig_core::streaming::{Part, PartKind};
    use std::sync::Arc;

    /// The request mapping: the prompt last, the history before it, the
    /// system prompt first, tools attached — rig's own rules, pinned here
    /// so the mapping cannot drift.
    #[test]
    fn the_request_maps_the_loop_vocabulary() -> SharedResult<()> {
        let request = ModelRequest {
            system: Some("you are a harness".into()),
            history: vec![
                Message::user("first"),
                Message::assistant("answer"),
                Message::user("the prompt"),
            ],
            tools: vec![Arc::new(rig_core::completion::ToolDefinition::new(
                ToolName::new("echo").map_err(|_| "never")?,
                "echo the input".to_string(),
                serde_json::json!({"type": "object"}),
            ))],
            temperature: Some(0.2),
            max_tokens: Some(1024),
        };
        let built = build_request(request)?;
        assert_eq!(built.chat_history.len(), 4, "system + history");
        assert_eq!(
            built.chat_history.first().map(std::sync::Arc::as_ref),
            Some(&Message::system("you are a harness"))
        );
        assert_eq!(
            built.chat_history.last().map(std::sync::Arc::as_ref),
            Some(&Message::user("the prompt"))
        );
        assert_eq!(built.tools.len(), 1);
        assert_eq!(built.temperature, Some(0.2));
        assert_eq!(built.max_tokens, Some(1024));

        // an empty history is a mistake, caught before any wire
        assert!(build_request(ModelRequest::default()).is_err());
        Ok(())
    }

    /// The fold: a finalized text part becomes one text item, a finalized
    /// tool call becomes the loop's tool call, deltas stream by.
    #[test]
    fn stream_events_fold_into_loop_items() -> SharedResult<()> {
        let part = Part::new(0);
        assert!(
            fold_event(StreamEvent::Text {
                part,
                text: "delta".into()
            })
            .is_none(),
            "deltas fold at the end"
        );
        assert!(
            fold_event(StreamEvent::Start {
                part,
                kind: PartKind::Text,
                name: None
            })
            .is_none()
        );
        let text = fold_event(StreamEvent::End {
            part,
            content: AssistantContent::Text(rig_core::message::Text::new("hello")),
        });
        assert_eq!(text, Some(ModelItem::Text("hello".into())));

        let call = RigToolCall::new(
            CallId::from_wire("call_1"),
            ToolFunction::new(
                ToolName::new("echo").map_err(|_| "never")?,
                serde_json::json!({"message": "hi"}),
            ),
        );
        let folded = fold_event(StreamEvent::End {
            part,
            content: AssistantContent::ToolCall(call),
        });
        assert_eq!(
            folded,
            Some(ModelItem::ToolCall(ModelToolCall {
                id: "call_1".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "hi"}),
            }))
        );
        // reasoning parts fold to nothing — the taxonomy has no reasoning
        // item yet
        let reasoning = AssistantContent::Reasoning(rig_core::message::Reasoning::default());
        assert!(
            fold_event(StreamEvent::End {
                part,
                content: reasoning
            })
            .is_none()
        );
        Ok(())
    }

    /// A default assistant message carries no content — the shape the
    /// fold's reasoning case builds on.
    #[test]
    fn a_default_assistant_message_is_empty() {
        assert!(AssistantMessage::default().content.is_empty());
    }
}
