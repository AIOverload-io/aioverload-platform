//! The canonical lifecycle events every platform service shares.
//!
//! Cross-service state changes travel as events, never direct HTTP where an event
//! fits, and these are the ones every service understands. Each event has a stable,
//! versioned subject and a typed payload:
//!
//! | Event           | Subject                  | Payload type     |
//! |-----------------|--------------------------|------------------|
//! | env created     | `sandbox.v0.env.created`  | [`EnvCreated`]   |
//! | env ready       | `sandbox.v0.env.ready`    | [`EnvReady`]     |
//! | env destroyed   | `sandbox.v0.env.destroyed`| [`EnvDestroyed`] |
//! | agent launched  | `agent.v0.launched`       | [`AgentLaunched`]|
//! | session started | `session.v0.started`      | [`SessionStarted`]|
//! | run completed   | `run.v0.completed`        | [`RunCompleted`] |
//!
//! The registry [`events`] is data: new lifecycle events are entries here, and
//! [`crate::schema`] turns the registry into the committed JSON Schema contracts.
//! Payloads carry the essential ids and a free-form `metadata` map for extension
//! data — everything a service wants to attach without a new event type.

use std::collections::BTreeMap;

use schemars::schema_for;
use schemars::{JsonSchema, Schema};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::subject::Subject;

/// One entry of the lifecycle event registry: the canonical subject, the payload
/// type it carries, and the closure generating that payload's JSON Schema.
#[derive(Debug, Clone, Copy)]
pub struct LifecycleEventSpec {
    /// The stable, versioned subject of the event, e.g. `sandbox.v0.env.created`.
    pub subject: &'static str,
    /// The Rust payload type carried on the subject, e.g. `EnvCreated`.
    pub payload_type: &'static str,
    /// Generates the JSON Schema of the payload type.
    pub schema: fn() -> Schema,
}

impl LifecycleEventSpec {
    /// Parses the canonical subject into a validated [`Subject`].
    ///
    /// # Errors
    ///
    /// Returns an error if the registry entry itself is malformed — a bug in this
    /// crate, caught by the unit tests of this module.
    pub fn subject(&self) -> crate::SharedResult<Subject> {
        Subject::parse(self.subject)
    }
}

/// `sandbox.v0.env.created`: a sandbox environment was created (it is not ready yet).
pub const ENV_CREATED: LifecycleEventSpec = LifecycleEventSpec {
    subject: "sandbox.v0.env.created",
    payload_type: "EnvCreated",
    schema: || schema_for!(EnvCreated),
};

/// `sandbox.v0.env.ready`: the environment finished booting, its tools and services
/// are up.
pub const ENV_READY: LifecycleEventSpec = LifecycleEventSpec {
    subject: "sandbox.v0.env.ready",
    payload_type: "EnvReady",
    schema: || schema_for!(EnvReady),
};

/// `sandbox.v0.env.destroyed`: the environment is torn down.
pub const ENV_DESTROYED: LifecycleEventSpec = LifecycleEventSpec {
    subject: "sandbox.v0.env.destroyed",
    payload_type: "EnvDestroyed",
    schema: || schema_for!(EnvDestroyed),
};

/// `agent.v0.launched`: a harness was launched for an agent, inside an environment
/// when there is one.
pub const AGENT_LAUNCHED: LifecycleEventSpec = LifecycleEventSpec {
    subject: "agent.v0.launched",
    payload_type: "AgentLaunched",
    schema: || schema_for!(AgentLaunched),
};

/// `session.v0.started`: an interactive session between a principal and an agent
/// started.
pub const SESSION_STARTED: LifecycleEventSpec = LifecycleEventSpec {
    subject: "session.v0.started",
    payload_type: "SessionStarted",
    schema: || schema_for!(SessionStarted),
};

/// `run.v0.completed`: an agent run finished, successfully or not.
pub const RUN_COMPLETED: LifecycleEventSpec = LifecycleEventSpec {
    subject: "run.v0.completed",
    payload_type: "RunCompleted",
    schema: || schema_for!(RunCompleted),
};

/// The registry of all canonical lifecycle events, in a stable order.
#[must_use]
pub fn events() -> &'static [LifecycleEventSpec] {
    &[
        ENV_CREATED,
        ENV_READY,
        ENV_DESTROYED,
        AGENT_LAUNCHED,
        SESSION_STARTED,
        RUN_COMPLETED,
    ]
}

/// How an agent run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    /// The run produced its result.
    Succeeded,
    /// The run aborted or errored.
    Failed,
}

/// Payload of the `sandbox.v0.env.created` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvCreated {
    /// Id of the created environment.
    pub env_id: Uuid,
    /// Human-readable environment name.
    pub name: String,
    /// Container image the environment runs.
    pub image: String,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Payload of the `sandbox.v0.env.ready` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvReady {
    /// Id of the environment that became ready.
    pub env_id: Uuid,
    /// Services that finished booting, from the service catalog.
    pub services: Vec<String>,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Payload of the `sandbox.v0.env.destroyed` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvDestroyed {
    /// Id of the destroyed environment.
    pub env_id: Uuid,
    /// Why the environment was destroyed, when it is worth recording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Payload of the `agent.v0.launched` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentLaunched {
    /// Id of the launched agent.
    pub agent_id: Uuid,
    /// Environment the harness runs in, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_id: Option<Uuid>,
    /// Harness profile used, from the adapter registry.
    pub harness: String,
    /// Principal that launched the agent.
    pub launched_by: Uuid,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Payload of the `session.v0.started` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionStarted {
    /// Id of the started session.
    pub session_id: Uuid,
    /// Agent the session runs against.
    pub agent_id: Uuid,
    /// Principal the session belongs to; an agent always acts on behalf of one.
    pub principal_id: Uuid,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Payload of the `run.v0.completed` lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunCompleted {
    /// Id of the finished run.
    pub run_id: Uuid,
    /// Session the run belongs to, when it ran inside one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// Agent that ran, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// How the run ended.
    pub outcome: RunOutcome,
    /// Harness exit code, when the harness provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Wall-clock duration of the run in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Free-form extension data.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_subjects_are_the_canonical_ones() -> crate::SharedResult<()> {
        let expected = [
            ("sandbox.v0.env.created", "EnvCreated"),
            ("sandbox.v0.env.ready", "EnvReady"),
            ("sandbox.v0.env.destroyed", "EnvDestroyed"),
            ("agent.v0.launched", "AgentLaunched"),
            ("session.v0.started", "SessionStarted"),
            ("run.v0.completed", "RunCompleted"),
        ];
        assert_eq!(events().len(), expected.len());
        for (spec, (subject, payload_type)) in events().iter().zip(expected) {
            assert_eq!(spec.subject, subject);
            assert_eq!(spec.payload_type, payload_type);
        }
        Ok(())
    }

    #[test]
    fn registry_subjects_parse_as_valid_versioned_subjects() {
        for spec in events() {
            let subject = spec.subject().expect("registry subject is valid");
            assert_eq!(subject.to_string(), spec.subject);
            assert_eq!(subject.version(), crate::subject::Version::V0);
        }
    }

    #[test]
    fn every_payload_generates_a_schema() {
        for spec in events() {
            let schema = serde_json::to_value((spec.schema)()).unwrap();
            assert!(
                schema.get("type").is_some() || schema.get("properties").is_some(),
                "{} payload schema looks empty",
                spec.payload_type
            );
            let json = schema.to_string();
            assert!(
                json.contains("env_id")
                    || json.contains("agent_id")
                    || json.contains("session_id")
                    || json.contains("run_id")
            );
        }
    }

    #[test]
    fn run_outcome_is_snake_case_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&RunOutcome::Succeeded).unwrap(),
            r#""succeeded""#
        );
        assert_eq!(
            serde_json::to_string(&RunOutcome::Failed).unwrap(),
            r#""failed""#
        );
    }

    #[test]
    fn env_created_roundtrips_and_defaults_metadata() {
        let payload = EnvCreated {
            env_id: Uuid::now_v7(),
            name: "demo".into(),
            image: "python:3.13".into(),
            metadata: BTreeMap::new(),
        };
        let json = serde_json::to_string(&payload).unwrap();
        let parsed: EnvCreated = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, payload);

        // foreign producers may omit metadata entirely
        let minimal = format!(
            r#"{{"env_id":"{}","name":"n","image":"i"}}"#,
            payload.env_id
        );
        let parsed: EnvCreated = serde_json::from_str(&minimal).unwrap();
        assert!(parsed.metadata.is_empty());
    }
}
