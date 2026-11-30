//! The curated Pi adapter: `pi --mode rpc --no-session` — pi's purpose-built
//! interface for process isolation and custom clients (stdin JSONL with
//! client-supplied correlation ids; close stdin for orderly shutdown —
//! exactly the one-shot pipe model the launcher's engine speaks).
//!
//! The researched flags (reports/2026-11-30-research-harnesses.md, VERIFIED
//! against the pi docs): `pi --mode rpc --no-session`, stdout reserved for
//! protocol records, diagnostics to stderr. The flags live in the catalog
//! entry; this adapter builds the request script and parses the event
//! records.
//!
//! **Honest scope, round 1:** the research verified pi's *interfaces* and
//! its documented event model (session header, agent/turn lifecycle,
//! message deltas, `tool_execution` with args/results/duration, usage and
//! cost) but not the exact record keys of the rpc dialect. The request
//! envelope below is the documented shape (bidirectional JSONL,
//! client-supplied correlation ids) with assumed method names; the parser
//! maps the documented event kinds by name and passes every unknown record
//! through as a `log` event — data is never dropped. The recorded-output
//! contract test the research prescribes pins the exact keys once a real
//! pi run lands; nothing here fails on an unknown shape.
//!
//! Pinned CLI: `@earendil-works/pi-coding-agent` 1.7.0, MIT.

use crate::harnesses::{HarnessAdapter, HarnessKind, LaunchInputs, SpawnPlan, compose_argv};
use crate::state::RunEvent;
use aioverload_shared::SharedResult;

use super::claude::log_line;

/// The Pi adapter, kind [`HarnessKind::PiRpc`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PiAdapter;

impl HarnessAdapter for PiAdapter {
    fn kind(&self) -> HarnessKind {
        HarnessKind::PiRpc
    }

    fn plan(&self, inputs: &LaunchInputs) -> SharedResult<SpawnPlan> {
        let (cmd, env) = compose_argv(inputs.entry, inputs.profile, inputs.prompt, false)?;
        let request = serde_json::json!({
            "id": inputs.run_id.to_string(),
            "method": "prompt",
            "params": { "prompt": inputs.prompt },
        });
        Ok(SpawnPlan {
            cmd,
            stdin: Some(serde_json::to_string(&request)?),
            stdin_after_session: None,
            env,
        })
    }

    fn parse_line(&self, line: &str, out: &mut Vec<RunEvent>) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            out.push(log_line(line));
            return;
        };
        // responses to the client's own requests carry the correlation id
        if value.get("id").is_some() && value.get("result").is_some() {
            out.push(RunEvent::new(
                RunEvent::TURN_COMPLETED,
                serde_json::json!({ "reason": "end_turn", "response": value["result"] }),
            ));
            return;
        }
        if value.get("error").is_some() {
            out.push(RunEvent::new(
                RunEvent::TURN_FAILED,
                serde_json::json!({ "error": value["error"] }),
            ));
            return;
        }
        // the documented event model, mapped by kind name
        let Some(kind) = value.get("type").and_then(|t| t.as_str()) else {
            out.push(log_line(line));
            return;
        };
        let kind = kind.trim_start_matches("pi.");
        match kind {
            "session" => out.push(RunEvent::new(RunEvent::THREAD_STARTED, item_data(&value))),
            "agent_start" | "turn_start" => {
                out.push(RunEvent::new(RunEvent::TURN_STARTED, item_data(&value)))
            }
            "message_start" => out.push(RunEvent::new(RunEvent::ITEM_STARTED, item_data(&value))),
            "message_delta" | "message" => {
                out.push(RunEvent::new(RunEvent::ITEM_UPDATED, item_data(&value)))
            }
            "message_end" => out.push(RunEvent::new(RunEvent::ITEM_COMPLETED, item_data(&value))),
            "tool_execution" => {
                out.push(RunEvent::new(RunEvent::ITEM_COMPLETED, item_data(&value)))
            }
            "usage" | "cost" => out.push(RunEvent::new(RunEvent::USAGE, item_data(&value))),
            "agent_end" | "turn_end" => {
                out.push(RunEvent::new(RunEvent::TURN_COMPLETED, item_data(&value)))
            }
            "error" | "agent_error" => {
                out.push(RunEvent::new(RunEvent::TURN_FAILED, item_data(&value)))
            }
            _ => out.push(log_line(line)),
        }
    }
}

/// The payload a mapped event carries: the source record minus its `type`
/// tag.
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
            id: "pi".into(),
            name: "Pi".into(),
            description: String::new(),
            kind: HarnessKind::PiRpc,
            protocol: "pi-rpc-jsonl".into(),
            command: "pi".into(),
            args: vec!["--mode".into(), "rpc".into(), "--no-session".into()],
            env: BTreeMap::new(),
            capabilities: vec!["headless".into()],
        }
    }

    /// The plan carries the researched flags and the prompt rides stdin,
    /// never argv.
    #[test]
    fn the_plan_pipes_the_prompt_over_stdin() -> SharedResult<()> {
        let entry = entry();
        let profile = HarnessProfile::default();
        let run_id = Uuid::now_v7();
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "say hi",
            cwd: crate::harnesses::WORKSPACE,
            run_id,
        };
        let plan = PiAdapter.plan(&inputs)?;
        assert_eq!(plan.cmd, ["pi", "--mode", "rpc", "--no-session"]);
        let stdin = plan.stdin.expect("the request script");
        let parsed: serde_json::Value = serde_json::from_str(&stdin)?;
        assert_eq!(parsed["id"], run_id.to_string());
        assert_eq!(parsed["method"], "prompt");
        assert_eq!(parsed["params"]["prompt"], "say hi");
        Ok(())
    }

    /// A `{prompt}` slot in a stdin kind's args refuses to plan — the
    /// prompt must never double-place.
    #[test]
    fn a_prompt_slot_refuses_for_stdin_kinds() {
        let mut entry = entry();
        entry.args.push("{prompt}".into());
        let profile = HarnessProfile::default();
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "x",
            cwd: crate::harnesses::WORKSPACE,
            run_id: Uuid::now_v7(),
        };
        let error = PiAdapter.plan(&inputs).unwrap_err().to_string();
        assert!(error.contains("stdin"), "{error}");
    }

    /// The documented event kinds map onto the taxonomy; unknown records
    /// pass through as logs.
    #[test]
    fn the_documented_event_model_parses() {
        let adapter = PiAdapter;
        let mut out = Vec::new();

        adapter.parse_line(r#"{"type":"session","id":"s1","model":"gpt-5"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::THREAD_STARTED);
        assert_eq!(out[0].data["id"], "s1");

        out.clear();
        adapter.parse_line(r#"{"type":"agent_start"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_STARTED);

        out.clear();
        adapter.parse_line(r#"{"type":"message_delta","text":"hi"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::ITEM_UPDATED);
        assert_eq!(out[0].data["text"], "hi");

        out.clear();
        adapter.parse_line(
            r#"{"type":"tool_execution","tool":"bash","args":"ls","duration_ms":12}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::ITEM_COMPLETED);
        assert_eq!(out[0].data["tool"], "bash");

        out.clear();
        adapter.parse_line(
            r#"{"type":"usage","input_tokens":1,"output_tokens":2}"#,
            &mut out,
        );
        assert_eq!(out[0].kind, RunEvent::USAGE);

        out.clear();
        adapter.parse_line(r#"{"type":"agent_end"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_COMPLETED);

        out.clear();
        adapter.parse_line(r#"{"id":"run","result":{"text":"done"}}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_COMPLETED);
        assert_eq!(out[0].data["response"]["text"], "done");

        out.clear();
        adapter.parse_line(r#"{"error":"boom"}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::TURN_FAILED);

        out.clear();
        adapter.parse_line(r#"{"type":"brand_new","x":1}"#, &mut out);
        assert_eq!(out[0].kind, RunEvent::LOG);

        out.clear();
        adapter.parse_line("garbage", &mut out);
        assert_eq!(out[0].kind, RunEvent::LOG);
    }
}
