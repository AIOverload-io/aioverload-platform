//! The curated Claude Code adapter: headless invocation with the safe
//! scripted mode, output parsed from `stream-json` NDJSON.
//!
//! The researched flags (reports/2026-11-30-research-harnesses.md, VERIFIED
//! against the headless docs): `claude -p "<prompt>" --bare
//! --output-format stream-json` — `--bare` is the isolation-critical one
//! (without it, a `-p` run executes hooks from `.claude/settings.json` and
//! connects `.mcp.json` servers even in an untrusted folder). The flags
//! live in the catalog entry, not here; this adapter only composes the
//! plan and parses the output.
//!
//! Pinned CLI: `@anthropic-ai/claude-code` 2.1.332, Node 22+; proprietary
//! license — spawn-only, noted in the README.

use crate::harnesses::{HarnessAdapter, HarnessKind, LaunchInputs, SpawnPlan, compose_argv};
use crate::state::RunEvent;
use aioverload_shared::SharedResult;

/// The Claude Code adapter, kind [`HarnessKind::ClaudeCli`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ClaudeAdapter;

impl HarnessAdapter for ClaudeAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::ClaudeCli
    }

    fn plan(&self, inputs: &LaunchInputs) -> SharedResult<SpawnPlan> {
        let (cmd, env) = compose_argv(inputs.entry, inputs.profile, inputs.prompt, true)?;
        Ok(SpawnPlan {
            cmd,
            stdin: None,
            stdin_after_session: None,
            env,
        })
    }

    fn parse_line(&self, line: &str, out: &mut Vec<RunEvent>) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            out.push(log_line(line));
            return;
        };
        let kind = value
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or_default();
        match kind {
            "system" => {
                // the init banner: model, session id, tools — worth keeping
                out.push(log_line(line));
            }
            "assistant" => {
                let text = value
                    .pointer("/message/content")
                    .and_then(|content| content.as_array())
                    .map(|blocks| {
                        blocks
                            .iter()
                            .filter(|block| {
                                block.get("type").and_then(|t| t.as_str()) == Some("text")
                            })
                            .filter_map(|block| block.get("text").and_then(|t| t.as_str()))
                            .collect::<Vec<_>>()
                            .join("")
                    })
                    .unwrap_or_default();
                let session = value.get("session_id").and_then(|s| s.as_str());
                out.push(RunEvent::new(
                    RunEvent::ITEM_COMPLETED,
                    serde_json::json!({
                        "item_type": "agent_message",
                        "text": text,
                        "session_id": session,
                    }),
                ));
            }
            "result" => {
                let subtype = value
                    .get("subtype")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default();
                if let Some(usage) = value.get("usage").filter(|u| !u.is_null()) {
                    out.push(RunEvent::new(RunEvent::USAGE, usage.clone()));
                }
                if subtype == "success" {
                    out.push(RunEvent::new(
                        RunEvent::TURN_COMPLETED,
                        serde_json::json!({
                            "reason": "end_turn",
                            "result": value.get("result").and_then(|r| r.as_str()).unwrap_or_default(),
                        }),
                    ));
                } else {
                    out.push(RunEvent::new(
                        RunEvent::TURN_FAILED,
                        serde_json::json!({ "error": subtype }),
                    ));
                }
            }
            _ => out.push(log_line(line)),
        }
    }
}

/// One passthrough log event.
pub(crate) fn log_line(line: &str) -> RunEvent {
    RunEvent::new(RunEvent::LOG, serde_json::json!({ "line": line }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessEntry, HarnessProfile};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    /// A catalog entry shaped like the committed one.
    fn entry() -> HarnessEntry {
        HarnessEntry {
            id: "claude-code".into(),
            name: "Claude Code".into(),
            description: String::new(),
            kind: HarnessKind::ClaudeCli,
            protocol: "claude-stream-json".into(),
            command: "claude".into(),
            args: vec![
                "-p".into(),
                "{prompt}".into(),
                "--bare".into(),
                "--output-format".into(),
                "stream-json".into(),
            ],
            env: BTreeMap::from([("DISABLE_AUTOUPDATER".to_string(), "1".to_string())]),
            capabilities: vec!["headless".into()],
        }
    }

    /// The plan carries the researched flags with the prompt as one argv
    /// element, and the profile's env and args layer on top.
    #[test]
    fn the_plan_carries_the_researched_flags() -> SharedResult<()> {
        let entry = entry();
        let profile = HarnessProfile {
            extra_args: vec!["--model".into(), "sonnet".into()],
            env: BTreeMap::from([("ANTHROPIC_API_KEY".to_string(), "sk-test".to_string())]),
            ..HarnessProfile::default()
        };
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "summarize this repo",
            cwd: crate::harnesses::WORKSPACE,
            run_id: Uuid::now_v7(),
        };
        let plan = ClaudeAdapter.plan(&inputs)?;
        assert_eq!(
            plan.cmd,
            [
                "claude",
                "-p",
                "summarize this repo",
                "--bare",
                "--output-format",
                "stream-json",
                "--model",
                "sonnet",
            ]
        );
        assert_eq!(
            plan.env.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-test")
        );
        assert_eq!(
            plan.env.get("DISABLE_AUTOUPDATER").map(String::as_str),
            Some("1")
        );
        assert!(plan.stdin.is_none());
        Ok(())
    }

    /// Recorded stream-json output parses into the taxonomy: an assistant
    /// message becomes an item, the result becomes usage plus a completed
    /// turn, unknown shapes flow through as logs.
    #[test]
    fn recorded_stream_json_parses_into_events() {
        let adapter = ClaudeAdapter;
        let mut out = Vec::new();

        adapter.parse_line(
            r#"{"type":"system","subtype":"init","model":"claude-sonnet-4-5","session_id":"s1"}"#,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::LOG);

        out.clear();
        adapter.parse_line(
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hello "}#,"stop_reason":null}],"session_id":"s1"}"#,
            &mut out,
        );
        // malformed JSON is a log, never a crash
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::LOG);

        out.clear();
        adapter.parse_line(
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hello"},{"type":"text","text":" world"}]},"session_id":"s1"}"#,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::ITEM_COMPLETED);
        assert_eq!(out[0].data["item_type"], "agent_message");
        assert_eq!(out[0].data["text"], "Hello world");

        out.clear();
        adapter.parse_line(
            r#"{"type":"result","subtype":"success","result":"done","usage":{"input_tokens":10,"output_tokens":5}}"#,
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, RunEvent::USAGE);
        assert_eq!(out[0].data["input_tokens"], 10);
        assert_eq!(out[1].kind, RunEvent::TURN_COMPLETED);
        assert_eq!(out[1].data["result"], "done");

        out.clear();
        adapter.parse_line(
            r#"{"type":"result","subtype":"error_during_execution","is_error":true}"#,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::TURN_FAILED);

        out.clear();
        adapter.parse_line("not json at all", &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::LOG);
    }
}
