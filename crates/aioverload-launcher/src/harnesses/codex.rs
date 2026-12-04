//! The curated Codex adapter: non-interactive `codex exec --json`, its
//! JSONL parsed into the taxonomy it *is* — codex-rs's `thread/turn/item.*`
//! vocabulary is the model the platform adopted (ADR-0011), so this adapter
//! is close to an identity mapping.
//!
//! The researched flags (reports/2026-11-30-research-harnesses.md, VERIFIED
//! against the non-interactive docs): `codex exec --json "<prompt>"`, plus
//! `--ephemeral` and `--ignore-user-config` so the run never picks up a
//! user profile it was never given. The flags live in the catalog entry;
//! this adapter only composes the plan and parses the output.
//!
//! Pinned CLI: `@openai/codex` 0.172.0, Apache-2.0.

use crate::harnesses::{HarnessAdapter, HarnessKind, LaunchInputs, SpawnPlan, compose_argv};
use crate::state::RunEvent;
use aioverload_shared::SharedResult;

use super::claude::log_line;

/// The Codex adapter, kind [`HarnessKind::CodexCli`].
#[derive(Debug, Clone, Copy, Default)]
pub struct CodexAdapter;

impl HarnessAdapter for CodexAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::CodexCli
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
        let Some(kind) = value.get("type").and_then(|t| t.as_str()) else {
            out.push(log_line(line));
            return;
        };
        // codex's own names map one-to-one onto the platform taxonomy; the
        // item payloads ride through as data
        match kind {
            "thread.started" => {
                out.push(RunEvent::new(RunEvent::THREAD_STARTED, item_data(&value)))
            }
            "turn.started" => out.push(RunEvent::new(RunEvent::TURN_STARTED, item_data(&value))),
            "item.started" => out.push(RunEvent::new(RunEvent::ITEM_STARTED, item_data(&value))),
            "item.updated" => out.push(RunEvent::new(RunEvent::ITEM_UPDATED, item_data(&value))),
            "item.completed" => {
                out.push(RunEvent::new(RunEvent::ITEM_COMPLETED, item_data(&value)))
            }
            "turn.completed" => {
                out.push(RunEvent::new(RunEvent::TURN_COMPLETED, item_data(&value)))
            }
            "turn.failed" | "error" => {
                out.push(RunEvent::new(RunEvent::TURN_FAILED, item_data(&value)))
            }
            "usage" => out.push(RunEvent::new(RunEvent::USAGE, item_data(&value))),
            _ => out.push(log_line(line)),
        }
    }
}

/// The payload a mapped event carries: the source record minus its `type`
/// tag — the taxonomy owns the kind, the data owns the rest.
fn item_data(value: &serde_json::Value) -> serde_json::Value {
    let mut data = value.clone();
    if let Some(object) = data.as_object_mut() {
        object.remove("type");
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessEntry, HarnessProfile};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn entry() -> HarnessEntry {
        HarnessEntry {
            id: "codex".into(),
            name: "Codex".into(),
            description: String::new(),
            kind: HarnessKind::CodexCli,
            protocol: "codex-jsonl".into(),
            command: "codex".into(),
            args: vec![
                "exec".into(),
                "--json".into(),
                "--ephemeral".into(),
                "--ignore-user-config".into(),
                "{prompt}".into(),
            ],
            env: BTreeMap::new(),
            capabilities: vec!["headless".into()],
        }
    }

    /// The plan carries the researched flags.
    #[test]
    fn the_plan_carries_the_researched_flags() -> SharedResult<()> {
        let entry = entry();
        let profile = HarnessProfile::default();
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "find the bug",
            cwd: crate::harnesses::WORKSPACE,
            run_id: Uuid::now_v7(),
        };
        let plan = CodexAdapter.plan(&inputs)?;
        assert_eq!(
            plan.cmd,
            [
                "codex",
                "exec",
                "--json",
                "--ephemeral",
                "--ignore-user-config",
                "find the bug"
            ]
        );
        assert!(plan.stdin.is_none());
        Ok(())
    }

    /// Recorded codex JSONL parses near-identically onto the taxonomy —
    /// this vocabulary is where the taxonomy comes from (ADR-0011).
    #[test]
    fn recorded_codex_jsonl_parses_into_events() {
        let adapter = CodexAdapter;
        let mut out = Vec::new();

        adapter.parse_line(r#"{"type":"thread.started","thread_id":"th_1"}"#, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::THREAD_STARTED);
        assert_eq!(out[0].data["thread_id"], "th_1");
        assert!(
            out[0].data.get("type").is_none(),
            "the tag does not ride the data"
        );

        out.clear();
        adapter.parse_line(
            r#"{"type":"item.completed","item":{"type":"command_execution","command":"cargo test","aggregated_output":"ok"}}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::ITEM_COMPLETED);
        assert_eq!(out[0].data["item"]["type"], "command_execution");
        assert_eq!(out[0].data["item"]["command"], "cargo test");

        out.clear();
        adapter.parse_line(r#"{"type":"turn.completed","reason":"done"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_COMPLETED);
        assert_eq!(out[0].data["reason"], "done");

        out.clear();
        adapter.parse_line(r#"{"type":"error","message":"boom"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_FAILED);
        assert_eq!(out[0].data["message"], "boom");

        out.clear();
        adapter.parse_line(
            r#"{"type":"usage","input_tokens":1,"output_tokens":2}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::USAGE);

        out.clear();
        adapter.parse_line(r#"{"type":"brand_new_shape","x":1}"#, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, RunEvent::LOG);
    }
}
