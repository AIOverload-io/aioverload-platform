//! The generic action wire (ADR-0023 §4): the command an orchestrator
//! publishes to a connector and the outcome the connector publishes back —
//! eventing's concern, beside the command envelopes. A connector compiles
//! against these types and never imports the orchestrator or its engine.
//!
//! The wire rides the connector-segment subjects
//! (`workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`, the
//! outcome on `…​.evt.completed` — see [`crate::command::connector_command_subject`]);
//! the confinement of who may publish them is the per-service exact NATS ACL
//! of the deployment, the guard's contract is `ConnectorAction` with any
//! verified publisher (ADR-0022 §6).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::SharedResult;
use crate::command::connector_command_subject;
use crate::subject::{Subject, Version};

/// The subject domain of the action wire (ADR-0022 §6).
const ACTION_DOMAIN: &str = "workflows";
/// The subject kind of the action wire.
const ACTION_KIND: &str = "action";
/// The invoke verb of the action wire.
const ACTION_INVOKE: &str = "invoke";
/// The completed event of the action wire.
const ACTION_COMPLETED: &str = "completed";

/// Builds the invoke command subject of one connector:
/// `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`
/// (ADR-0022 §6) — the exact subject the orchestrator publishes and the
/// connector's durable consumes; the connector segment keeps per-connector
/// streams, durables and ACLs exact.
///
/// # Errors
///
/// Returns an error when the connector id is not a valid subject segment
/// (`[a-z0-9_-]`, no wildcards — the [`Subject`] rules).
pub fn action_invoke_subject(
    connector: impl AsRef<str>,
    step_execution_id: Uuid,
) -> SharedResult<Subject> {
    connector_command_subject(
        ACTION_DOMAIN,
        Version::V0,
        ACTION_KIND,
        connector,
        step_execution_id.to_string(),
        ACTION_INVOKE,
    )
}

/// Builds the completed-outcome event subject of one connector:
/// `workflows.v0.action.<connector>.<step_execution_id>.evt.completed`
/// (ADR-0022 §6) — mirrored on the effects stream the waiting step reads.
///
/// # Errors
///
/// Returns an error when the connector id is not a valid subject segment
/// (`[a-z0-9_-]`, no wildcards — the [`Subject`] rules).
pub fn action_completed_subject(
    connector: impl AsRef<str>,
    step_execution_id: Uuid,
) -> SharedResult<Subject> {
    Subject::new(
        ACTION_DOMAIN,
        Version::V0,
        format!(
            "{ACTION_KIND}.{}.{step_execution_id}.evt.{ACTION_COMPLETED}",
            connector.as_ref()
        ),
    )
}

/// A deterministic connector call, as the definition data carries it: the
/// connector id, the operation on it, and free-form call parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActionSpec {
    /// The connector id — one exact subject segment (`[a-z0-9_-]`).
    pub connector: String,
    /// The operation on the connector, e.g. `post-message`.
    pub operation: String,
    /// Free-form call parameters.
    #[serde(default)]
    pub params: Value,
}

/// The action command: one step's call on a connector — the payload of
/// `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActionCommand {
    /// The step execution this command serves — the effect's idempotence
    /// key beside the envelope id.
    pub step_execution_id: Uuid,
    /// The execution the step belongs to.
    pub execution_id: String,
    /// The definition step id.
    pub step_id: String,
    /// The connector call.
    pub action: ActionSpec,
    /// The execution view when the step ran.
    pub context: Value,
}

/// Whether the effect ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    /// The effect executed.
    Success,
    /// The effect failed deterministically (no engine retry).
    Error,
}

/// The outcome of an effect command: mirrored on the correlated outcome
/// event the waiting step reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EffectOutcome {
    /// Success or deterministic error.
    pub status: EffectStatus,
    /// The effect's result data.
    pub result: Value,
    /// Why it failed, when it did.
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::SubjectFilter;

    #[test]
    fn the_wire_round_trips() -> crate::SharedResult<()> {
        let command = ActionCommand {
            step_execution_id: Uuid::now_v7(),
            execution_id: Uuid::now_v7().to_string(),
            step_id: "comment".to_string(),
            action: ActionSpec {
                connector: "acme".to_string(),
                operation: "issue.comment".to_string(),
                params: serde_json::json!({ "body": "hello" }),
            },
            context: serde_json::json!({ "input": {} }),
        };
        let text = serde_json::to_string(&command)?;
        let back: ActionCommand = serde_json::from_str(&text)?;
        assert_eq!(command, back);
        let outcome = EffectOutcome {
            status: EffectStatus::Success,
            result: serde_json::json!({ "id": 1 }),
            error: None,
        };
        let text = serde_json::to_string(&outcome)?;
        assert!(text.contains("\"status\":\"success\""), "{text}");
        let back: EffectOutcome = serde_json::from_str(&text)?;
        assert_eq!(outcome, back);
        Ok(())
    }

    #[test]
    fn the_action_subjects_are_exact_and_the_filters_match_them() -> crate::SharedResult<()> {
        let seid = Uuid::now_v7();
        let invoke = action_invoke_subject("github", seid)?;
        assert_eq!(
            invoke.to_string(),
            format!("workflows.v0.action.github.{seid}.cmd.invoke")
        );
        let completed = action_completed_subject("github", seid)?;
        assert_eq!(
            completed.to_string(),
            format!("workflows.v0.action.github.{seid}.evt.completed")
        );

        // The connector's exact command stream filter (ADR-0022 §6) matches
        // its own invoke and nothing else's.
        let github_cmd = SubjectFilter::new("workflows.v0.action.github.*.cmd.>")?;
        assert!(github_cmd.matches(&invoke));
        let gitlab_invoke = action_invoke_subject("gitlab", seid)?;
        assert!(
            !github_cmd.matches(&gitlab_invoke),
            "another connector's command never matches"
        );

        // The effects stream filter matches every connector's outcome and
        // no command.
        let effects = SubjectFilter::new("workflows.v0.action.*.*.evt.completed")?;
        assert!(effects.matches(&completed));
        assert!(effects.matches(&action_completed_subject("gitlab", seid)?));
        assert!(!effects.matches(&invoke), "a command is not an outcome");
        assert!(
            !effects.matches(&action_invoke_subject("github", seid)?),
            "no wildcard ambiguity between the cmd and evt namespaces"
        );

        // Wildcards are refused in the connector segment: no ambiguous wire.
        assert!(action_invoke_subject("git*hub", seid).is_err());
        assert!(action_completed_subject(">", seid).is_err());
        assert!(action_invoke_subject("", seid).is_err());
        Ok(())
    }
}
