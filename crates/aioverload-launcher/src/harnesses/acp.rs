//! The universal ACP adapter: any harness speaking the Agent Client Protocol
//! runs through this one adapter — ACP harnesses are configuration, not
//! code (ADR-0005). Vibe, Kimi and OpenCode run through it with zero custom
//! code, straight from their catalog entries.
//!
//! # The wire
//!
//! The client sequence is the documented ACP v1 flow (JSON-RPC 2.0 over
//! stdio, camelCase keys): `initialize` → `session/new` → `session/prompt`,
//! closing stdin for an orderly shutdown — built with the typed messages of
//! the ACP rust-sdk (`agent-client-protocol` 5.6.1, v5.6.1 per the
//! research), so the wire shape is the SDK's, not a hand-rolled copy.
//!
//! # The session-id correlation
//!
//! `session/prompt` must carry the session id the *agent* minted in its
//! `session/new` response — but the harness runs inside a sandbox
//! environment, and the sandbox exec route carries no interactive stdin.
//! The launcher's runner script bridges it inside the environment: the
//! prelude (`initialize` + `session/new`) is piped up front, a tiny static
//! driver script picks `sessionId` out of the relayed output, substitutes
//! it into the prompt template ([`SESSION_PLACEHOLDER`]), feeds it, and
//! closes stdin — the documented orderly shutdown. The driver is written
//! by the launcher, contains no caller data, and the session id passes a
//! strict charset filter before substitution.
//!
//! # The parse side
//!
//! `session/update` notifications map onto the run event taxonomy:
//! agent/thought/message chunks become `item.updated` deltas, tool calls
//! become `item.started`/`item.completed` by status, plans ride as items.
//! The `session/new` response opens the thread, the `session/prompt`
//! response closes the turn (its `stopReason` decides completed or
//! failed). Unknown shapes flow through as `log` events.
//!
//! **Documented limitation:** the prelude-plus-template pipe cannot answer
//! an agent's reverse requests (client-side `fs/read_text_file`,
//! elicitation) — a request from the agent lands as a `log` event and, if
//! the agent blocks on it, the run ends at the exec timeout instead. The
//! interactive path in the platform is the ours-harness session API.

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    ContentBlock, Implementation, InitializeRequest, NewSessionRequest, PromptRequest, SessionId,
    TextContent,
};
use aioverload_shared::SharedResult;

use super::claude::log_line;
use crate::harnesses::{HarnessAdapter, HarnessKind, LaunchInputs, SpawnPlan, compose_argv};
use crate::state::RunEvent;

/// Where the agent's session id goes in the prompt template — the driver
/// substitutes it after `session/new` answers.
pub const SESSION_PLACEHOLDER: &str = "@SESSION_ID@";

/// The JSON-RPC id of the `initialize` request.
const ID_INITIALIZE: u64 = 1;

/// The JSON-RPC id of the `session/new` request.
const ID_NEW_SESSION: u64 = 2;

/// The JSON-RPC id of the `session/prompt` request.
const ID_PROMPT: u64 = 3;

/// The ACP adapter, kind [`HarnessKind::Acp`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AcpAdapter;

impl HarnessAdapter for AcpAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Acp
    }

    fn plan(&self, inputs: &LaunchInputs) -> SharedResult<SpawnPlan> {
        let (cmd, env) = compose_argv(inputs.entry, inputs.profile, inputs.prompt, false)?;
        let client = Implementation::new("aioverload-launcher", env!("CARGO_PKG_VERSION"));
        let initialize = InitializeRequest::new(ProtocolVersion::V1);
        let mut initialize = initialize;
        initialize.client_info = Some(client);
        let new_session = NewSessionRequest::new(inputs.cwd);
        let prompt = PromptRequest::new(
            SessionId::new(SESSION_PLACEHOLDER),
            vec![ContentBlock::Text(TextContent::new(inputs.prompt))],
        );
        let prelude = format!(
            "{}\n{}\n",
            request(ID_INITIALIZE, "initialize", &initialize)?,
            request(ID_NEW_SESSION, "session/new", &new_session)?,
        );
        // the payload feeds a line reader on the far side of a pipe: it
        // carries its terminating newline, or the reader never sees it
        let followup = format!("{}\n", request(ID_PROMPT, "session/prompt", &prompt)?);
        Ok(SpawnPlan {
            cmd,
            stdin: Some(prelude),
            stdin_after_session: Some(followup),
            env,
        })
    }

    fn parse_line(&self, line: &str, out: &mut Vec<RunEvent>) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            out.push(log_line(line));
            return;
        };
        // a notification from the agent: the params carry the session id
        // and the update object with its `sessionUpdate` discriminator
        if value.get("method").and_then(|m| m.as_str()) == Some("session/update") {
            let params = value
                .get("params")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let session_id = params.get("sessionId").and_then(|s| s.as_str());
            let update = params
                .get("update")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let mut parsed = Vec::new();
            parse_update(&update, &mut parsed);
            for mut event in parsed {
                if let Some(object) = event.data.as_object_mut() {
                    object.insert("session_id".to_string(), serde_json::json!(session_id));
                }
                out.push(event);
            }
            return;
        }
        // a request from the agent (client-side fs, elicitation): the pipe
        // cannot answer it — the documented limitation — so it flows through
        // as a log instead of being silently dropped
        if value.get("method").is_some() && value.get("id").is_some() {
            out.push(RunEvent::new(
                RunEvent::LOG,
                serde_json::json!({
                    "line": line,
                    "note": "an agent request the one-shot pipe cannot answer",
                }),
            ));
            return;
        }
        // a response to one of the launcher's requests
        if let Some(id) = value.get("id").and_then(|id| id.as_u64()) {
            if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
                out.push(RunEvent::new(
                    RunEvent::TURN_FAILED,
                    serde_json::json!({ "error": error, "request_id": id }),
                ));
                return;
            }
            let result = value
                .get("result")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            match id {
                ID_NEW_SESSION => {
                    let session_id = result
                        .get("sessionId")
                        .and_then(|s| s.as_str())
                        .unwrap_or_default();
                    out.push(RunEvent::new(
                        RunEvent::THREAD_STARTED,
                        serde_json::json!({ "session_id": session_id }),
                    ));
                }
                ID_PROMPT => {
                    let stop = result
                        .get("stopReason")
                        .and_then(|s| s.as_str())
                        .unwrap_or_default();
                    if stop == "refused" {
                        out.push(RunEvent::new(
                            RunEvent::TURN_FAILED,
                            serde_json::json!({ "error": "the agent refused the turn" }),
                        ));
                    } else {
                        out.push(RunEvent::new(
                            RunEvent::TURN_COMPLETED,
                            serde_json::json!({ "reason": stop }),
                        ));
                    }
                }
                _ => out.push(log_line(line)),
            }
            return;
        }
        out.push(log_line(line));
    }
}

/// One JSON-RPC request line, the ACP wire envelope.
fn request(id: u64, method: &str, params: &impl serde::Serialize) -> SharedResult<String> {
    Ok(serde_json::to_string(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))?)
}

/// Parses one `session/update` update object onto the taxonomy: the
/// notification's `params.update` carries the `sessionUpdate` discriminator
/// and the update's own fields.
fn parse_update(update: &serde_json::Value, out: &mut Vec<RunEvent>) {
    let Some(kind) = update.get("sessionUpdate").and_then(|k| k.as_str()) else {
        out.push(RunEvent::new(
            RunEvent::LOG,
            serde_json::json!({ "line": update.to_string() }),
        ));
        return;
    };
    match kind {
        "agent_message_chunk" | "agent_thought_chunk" | "user_message_chunk" => {
            let item_type = match kind {
                "agent_thought_chunk" => "reasoning",
                "user_message_chunk" => "user_message",
                _ => "agent_message",
            };
            let text = update
                .pointer("/content/text")
                .and_then(|t| t.as_str())
                .unwrap_or_default();
            out.push(RunEvent::new(
                RunEvent::ITEM_UPDATED,
                serde_json::json!({
                    "item_type": item_type,
                    "text": text,
                    "message_id": update.get("messageId").and_then(|m| m.as_str()),
                }),
            ));
        }
        "tool_call" => {
            let status = update
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or_default();
            let kind_event = if status == "completed" || status == "failed" {
                RunEvent::ITEM_COMPLETED
            } else {
                RunEvent::ITEM_STARTED
            };
            out.push(RunEvent::new(
                kind_event,
                serde_json::json!({
                    "item_type": "tool_call",
                    "tool_call_id": update.get("toolCallId").and_then(|t| t.as_str()),
                    "title": update.get("title").and_then(|t| t.as_str()),
                    "kind": update.get("kind").and_then(|t| t.as_str()),
                    "status": status,
                }),
            ));
        }
        "plan" | "plan_update" => out.push(RunEvent::new(
            RunEvent::ITEM_UPDATED,
            serde_json::json!({ "item_type": "plan", "plan": update.clone() }),
        )),
        "usage" => out.push(RunEvent::new(RunEvent::USAGE, update.clone())),
        _ => out.push(RunEvent::new(
            RunEvent::LOG,
            serde_json::json!({ "line": update.to_string() }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessEntry, HarnessProfile};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn entry(id: &str, command: &str, args: &[&str]) -> HarnessEntry {
        HarnessEntry {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            kind: HarnessKind::Acp,
            protocol: "acp".into(),
            command: command.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: BTreeMap::new(),
            capabilities: vec!["acp".into()],
        }
    }

    /// The plan builds the documented client sequence with the SDK's wire
    /// types — camelCase keys, the prompt in a text content block, the
    /// session placeholder where the agent's id goes.
    #[test]
    fn the_plan_builds_the_documented_client_sequence() -> SharedResult<()> {
        let entry = entry("kimi", "kimi", &["acp"]);
        let profile = HarnessProfile::default();
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "list the files",
            cwd: "/workspace",
            run_id: uuid::Uuid::now_v7(),
        };
        let plan = AcpAdapter.plan(&inputs)?;
        assert_eq!(plan.cmd, ["kimi", "acp"]);
        let prelude = plan.stdin.expect("the prelude");
        let lines: Vec<&str> = prelude.trim_end().lines().collect();
        assert_eq!(lines.len(), 2, "initialize + session/new");

        let initialize: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(initialize["jsonrpc"], "2.0");
        assert_eq!(initialize["method"], "initialize");
        assert_eq!(initialize["params"]["protocolVersion"], 1);
        assert_eq!(
            initialize["params"]["clientInfo"]["name"],
            "aioverload-launcher"
        );

        let new_session: serde_json::Value = serde_json::from_str(lines[1])?;
        assert_eq!(new_session["method"], "session/new");
        assert_eq!(new_session["params"]["cwd"], "/workspace");
        assert_eq!(new_session["params"]["mcpServers"], serde_json::json!([]));

        let followup = plan.stdin_after_session.expect("the prompt template");
        let prompt: serde_json::Value = serde_json::from_str(&followup)?;
        assert_eq!(prompt["method"], "session/prompt");
        assert_eq!(prompt["params"]["sessionId"], SESSION_PLACEHOLDER);
        assert_eq!(prompt["params"]["prompt"][0]["type"], "text");
        assert_eq!(prompt["params"]["prompt"][0]["text"], "list the files");
        Ok(())
    }

    /// The prelude's `cwd` composes with the launch working directory.
    #[test]
    fn the_cwd_composes_from_the_launch() -> SharedResult<()> {
        let entry = entry("opencode", "opencode", &["acp"]);
        let profile = HarnessProfile::default();
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "x",
            cwd: "/workspace/nested",
            run_id: uuid::Uuid::now_v7(),
        };
        let plan = AcpAdapter.plan(&inputs)?;
        let prelude = plan.stdin.expect("the prelude");
        let second_line = prelude
            .trim_end()
            .lines()
            .nth(1)
            .expect("the session/new line");
        let new_session: serde_json::Value = serde_json::from_str(second_line)?;
        assert_eq!(new_session["params"]["cwd"], "/workspace/nested");
        assert!(PathBuf::from("/workspace/nested").is_absolute());
        Ok(())
    }

    /// A recorded ACP transcript parses onto the taxonomy: the session
    /// response opens the thread, chunks are deltas, the tool call
    /// completes, the prompt response closes the turn, an error fails it.
    #[test]
    fn a_recorded_acp_transcript_parses() {
        let adapter = AcpAdapter;
        let mut out = Vec::new();

        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{}}}"#,
            &mut out,
        );
        // the initialize response is not a run event, but it is never
        // dropped: it flows through as a log
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::LOG);

        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":2,"result":{"sessionId":"a1b2c3"}}"#,
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].kind, RunEvent::THREAD_STARTED);
        assert_eq!(out[1].data["session_id"], "a1b2c3");

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"a1b2c3","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Hello "},"messageId":"m1"}}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::ITEM_UPDATED);
        assert_eq!(out[0].data["item_type"], "agent_message");
        assert_eq!(out[0].data["text"], "Hello ");

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"thinking"},"messageId":"m0"}}}"#,
            &mut out,
        );
        assert_eq!(out[0].data["item_type"], "reasoning");

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"t1","title":"list files","kind":"execute","status":"in_progress"}}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::ITEM_STARTED);
        assert_eq!(out[0].data["item_type"], "tool_call");

        adapter.parse_line(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"t1","title":"list files","status":"completed"}}}"#,
            &mut out,
        );
        assert_eq!(out[1].kind, RunEvent::ITEM_COMPLETED);

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::TURN_COMPLETED);
        assert_eq!(out[0].data["reason"], "end_turn");

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"refused"}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::TURN_FAILED);

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"no session"}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::TURN_FAILED);

        out.clear();
        adapter.parse_line(
            r#"{"jsonrpc":"2.0","id":9,"method":"fs/read_text_file","params":{"path":"x"}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::LOG);
        assert!(
            out[0].data["note"]
                .as_str()
                .unwrap()
                .contains("cannot answer")
        );

        out.clear();
        adapter.parse_line(r#"{"brand":"new"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::LOG);
    }
}
