//! The public workflow contracts as data (ADR-0018 §1–2):
//! [`WorkflowDefinition`] with its seven step kinds, validation, and the
//! condition evaluator. These types are the whole definition vocabulary —
//! pure data, versioned, with JSON Schemas committed under `contracts/` —
//! and they never name an engine type.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

/// A named, versioned step graph. A published version is immutable: a
/// running execution never sees its definition change, and a definition
/// change is a new version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[schemars(
    description = "A named, versioned workflow definition: a step graph as data. Published versions are immutable."
)]
pub struct WorkflowDefinition {
    /// The definition name, e.g. `incident-response` (`[a-z0-9-]`).
    pub name: String,
    /// The published version; a definition change is a new version.
    pub version: u32,
    /// An explicit wall-clock deadline for the whole execution, in seconds.
    /// Expiry is the terminal `cancelled` state, never a silent hang.
    #[serde(default)]
    pub deadline_secs: Option<u64>,
    /// The steps, in execution order.
    pub steps: Vec<StepDefinition>,
}

/// One step of a definition: common fields plus the kind-specific payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct StepDefinition {
    /// Unique within the whole definition tree; `[a-z0-9-]` only, so it can
    /// ride NATS subjects and derived ids.
    pub id: String,
    /// Per-step timeout in seconds: the outcome wait of an `action`/`agent`
    /// step, the patience of a `wait` event variant, the deadline of an
    /// `approval`. Engine retries re-apply it per attempt.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Engine retry attempts for `action`/`agent` steps (default 1 = no
    /// retry). A retry re-derives the same envelope id, so the platform
    /// journal deduplicates it.
    #[serde(default)]
    pub attempts: Option<u32>,
    /// What the step does.
    #[serde(flatten)]
    pub kind: StepKind,
}

/// The seven step kinds of ADR-0018 §2 — `wait` covers both the timer and
/// the external-event variant. Adding a kind is a contract change with a
/// version bump, not a configuration entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepKind {
    /// Delegate work to an agent run through the launcher run face.
    Agent {
        /// The agent task.
        agent: AgentSpec,
    },
    /// A deterministic connector call.
    Action {
        /// The connector call.
        action: ActionSpec,
    },
    /// Wait for a timer or an external event.
    Wait {
        /// Which wait.
        wait: WaitSpec,
    },
    /// A decision assigned to a human principal, guarded and audited.
    Approval {
        /// The approval assignment.
        approval: ApprovalSpec,
    },
    /// Branch on data: run `then` when the condition holds, else `otherwise`.
    Condition {
        /// The branch.
        condition: ConditionSpec,
    },
    /// Fan out branches as child executions, fan in their outcomes.
    Parallel {
        /// The branches.
        parallel: ParallelSpec,
    },
    /// Compose another published definition as a child execution.
    Subworkflow {
        /// The reference.
        subworkflow: SubworkflowSpec,
    },
}

/// An agent task: what the launcher is asked to run. The agent step creates
/// a launcher Run referencing `job_id` + `workflow_execution_id` +
/// `step_execution_id` (ADR-0017).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct AgentSpec {
    /// The harness catalog id, e.g. `claude-code` or `ours`.
    pub harness: String,
    /// The task the harness runs; may carry `${dotted.path}` templates
    /// resolved against the execution view before the run is created
    /// (ADR-0022 §8).
    pub prompt: String,
    /// The launch profile to use; defaults to the harness id.
    #[serde(default)]
    pub profile: Option<String>,
    /// The workspace hand-off of ADR-0026 §3: a seeded snapshot in, a
    /// collected change-set out. Every field may carry `${dotted.path}`
    /// templates, resolved with the prompt's rules — a missing path fails
    /// the step deterministically before any run is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceSpec>,
}

/// The workspace hand-off an agent step asks the launcher for (ADR-0026
/// §3), mirrored field for field on the launcher run-face create contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    /// The object-store key of the seed snapshot archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_key: Option<String>,
    /// The SHA-256 the downloaded seed must hash to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_sha256: Option<String>,
    /// The workspace-relative path of the change-set manifest the run
    /// collects at finalize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_set_path: Option<String>,
}

/// A deterministic connector call — the definition vocabulary. The wire
/// type lives in aioverload-events (ADR-0023 §4) with the identical JSON
/// shape; [`From`] converts at the effects boundary. The step's command
/// rides `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke` —
/// the connector segment scopes each connector to its own exact stream,
/// durable and transport ACLs (ADR-0022 §6). String values in `params` (and
/// the agent step's `prompt`) may reference the execution view with
/// `${dotted.path}` templates: a whole-string reference substitutes the
/// typed value, an embedded one stringifies, `$${` escapes, and a missing
/// path fails the step deterministically before any effect (ADR-0022 §8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ActionSpec {
    /// The connector id — one exact subject segment (`[a-z0-9-]`).
    pub connector: String,
    /// The operation on the connector, e.g. `post-message`.
    pub operation: String,
    /// Free-form call parameters; strings may carry `${dotted.path}`
    /// templates resolved against the execution view before the command is
    /// published.
    #[serde(default)]
    pub params: Value,
}

impl From<ActionSpec> for aioverload_events::action::ActionSpec {
    fn from(spec: ActionSpec) -> Self {
        aioverload_events::action::ActionSpec {
            connector: spec.connector,
            operation: spec.operation,
            params: spec.params,
        }
    }
}

/// The wait variants: a durable timer, or an external event on a topic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WaitSpec {
    /// Wait for `duration_secs` (durable: a recovery resumes at the
    /// original wake time).
    Timer {
        /// How long.
        duration_secs: u64,
    },
    /// Wait for an external event signalled on `topic`.
    Event {
        /// The topic the event is signalled on (`[a-z0-9-]`).
        topic: String,
    },
}

/// A human approval assignment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ApprovalSpec {
    /// The principal allowed to decide — the owner the guard checks fresh
    /// at decision time.
    pub approver: Uuid,
    /// What the approver is asked to approve.
    #[serde(default)]
    pub prompt: String,
}

/// A data condition: equality of a context path against a value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[schema(no_recursion)]
pub struct ConditionSpec {
    /// If this holds, run `then`, else `otherwise`.
    #[serde(rename = "if")]
    pub condition: Condition,
    /// Steps when the condition holds.
    #[serde(default)]
    pub then: Vec<StepDefinition>,
    /// Steps when it does not.
    #[serde(default)]
    pub otherwise: Vec<StepDefinition>,
}

/// `path` (e.g. `steps.triage.output.severity`) equals `equals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Condition {
    /// Dotted path into the execution view (`input`, `steps.<id>.output…`).
    pub path: String,
    /// The value the path must equal (never null — a missing path would
    /// match).
    pub equals: Value,
}

/// Parallel branches; each becomes a child execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[schema(no_recursion)]
pub struct ParallelSpec {
    /// The branches, each a step list.
    pub branches: Vec<Vec<StepDefinition>>,
}

/// A subworkflow reference, pinned by name and version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct SubworkflowSpec {
    /// The referenced definition name.
    pub name: String,
    /// The referenced published version.
    pub version: u32,
    /// The input handed to the child execution.
    #[serde(default)]
    pub input: Value,
}

/// Why a definition was rejected at publish time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError(pub String);

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid workflow definition: {}", self.0)
    }
}

impl std::error::Error for ValidationError {}

pub(crate) fn valid_segment(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl WorkflowDefinition {
    /// Validates the whole tree: step ids unique and subject-safe, condition
    /// paths non-empty and non-null, waits well-formed, subworkflow
    /// references resolvable against `resolved` (name@version → definition)
    /// when given.
    ///
    /// # Errors
    ///
    /// Returns the first violation found.
    pub fn validate(
        &self,
        resolved: Option<&BTreeMap<String, WorkflowDefinition>>,
    ) -> Result<(), ValidationError> {
        if !valid_segment(&self.name) {
            return Err(ValidationError(format!(
                "definition name `{}` must be [a-z0-9-]",
                self.name
            )));
        }
        let mut ids = Vec::new();
        self.collect_ids(&self.steps, &mut ids)?;
        let mut seen = std::collections::HashSet::new();
        for id in &ids {
            if !seen.insert(id) {
                return Err(ValidationError(format!("step id `{id}` is declared twice")));
            }
        }
        self.check_subworkflows(&self.steps, resolved)
    }

    fn collect_ids(
        &self,
        steps: &[StepDefinition],
        ids: &mut Vec<String>,
    ) -> Result<(), ValidationError> {
        for step in steps {
            if !valid_segment(&step.id) {
                return Err(ValidationError(format!(
                    "step id `{}` must be [a-z0-9-]",
                    step.id
                )));
            }
            ids.push(step.id.clone());
            match &step.kind {
                StepKind::Action { action } if !valid_segment(&action.connector) => {
                    return Err(ValidationError(format!(
                        "action step `{}` connector `{}` must be [a-z0-9-] — it rides the command subject",
                        step.id, action.connector
                    )));
                }
                StepKind::Condition { condition } => {
                    if condition.condition.path.is_empty() {
                        return Err(ValidationError(format!(
                            "condition step `{}` has an empty path",
                            step.id
                        )));
                    }
                    if condition.condition.equals.is_null() {
                        return Err(ValidationError(format!(
                            "condition step `{}` compares against null; a missing path would match",
                            step.id
                        )));
                    }
                    self.collect_ids(&condition.then, ids)?;
                    self.collect_ids(&condition.otherwise, ids)?;
                }
                StepKind::Parallel { parallel } => {
                    if parallel.branches.is_empty() {
                        return Err(ValidationError(format!(
                            "parallel step `{}` has no branches",
                            step.id
                        )));
                    }
                    for branch in &parallel.branches {
                        self.collect_ids(branch, ids)?;
                    }
                }
                StepKind::Wait {
                    wait: WaitSpec::Event { topic },
                } if !valid_segment(topic) => {
                    return Err(ValidationError(format!(
                        "wait step `{}` topic `{topic}` must be [a-z0-9-]",
                        step.id
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_subworkflows(
        &self,
        steps: &[StepDefinition],
        resolved: Option<&BTreeMap<String, WorkflowDefinition>>,
    ) -> Result<(), ValidationError> {
        for step in steps {
            match &step.kind {
                StepKind::Subworkflow { subworkflow } => {
                    let key = format!("{}@{}", subworkflow.name, subworkflow.version);
                    if let Some(resolved) = resolved
                        && !resolved.contains_key(&key)
                    {
                        return Err(ValidationError(format!(
                            "subworkflow step `{}` references unpublished `{key}`",
                            step.id
                        )));
                    }
                }
                StepKind::Condition { condition } => {
                    self.check_subworkflows(&condition.then, resolved)?;
                    self.check_subworkflows(&condition.otherwise, resolved)?;
                }
                StepKind::Parallel { parallel } => {
                    for branch in &parallel.branches {
                        self.check_subworkflows(branch, resolved)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every subworkflow reference in the tree, as `name@version` keys.
    #[must_use]
    pub fn subworkflow_refs(&self) -> Vec<String> {
        let mut refs = Vec::new();
        fn walk(steps: &[StepDefinition], refs: &mut Vec<String>) {
            for step in steps {
                match &step.kind {
                    StepKind::Subworkflow { subworkflow } => {
                        refs.push(format!("{}@{}", subworkflow.name, subworkflow.version));
                    }
                    StepKind::Condition { condition } => {
                        walk(&condition.then, refs);
                        walk(&condition.otherwise, refs);
                    }
                    StepKind::Parallel { parallel } => {
                        for branch in &parallel.branches {
                            walk(branch, refs);
                        }
                    }
                    _ => {}
                }
            }
        }
        walk(&self.steps, &mut refs);
        refs.sort();
        refs.dedup();
        refs
    }

    /// Every approval step in the tree, as `(step_id, approver)` pairs — the
    /// starter registers one pending approval task per pair.
    #[must_use]
    pub fn approvals(&self) -> Vec<(String, Uuid)> {
        let mut out = Vec::new();
        fn walk(steps: &[StepDefinition], out: &mut Vec<(String, Uuid)>) {
            for step in steps {
                match &step.kind {
                    StepKind::Approval { approval } => {
                        out.push((step.id.clone(), approval.approver));
                    }
                    StepKind::Condition { condition } => {
                        walk(&condition.then, out);
                        walk(&condition.otherwise, out);
                    }
                    StepKind::Parallel { parallel } => {
                        for branch in &parallel.branches {
                            walk(branch, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        walk(&self.steps, &mut out);
        out
    }
}

/// Evaluates a condition against the execution view
/// (`{"input": …, "steps": {"<id>": {"status": …, "output": …}}}`).
/// A missing path evaluates to `null`, which never equals a validated
/// (non-null) `equals`.
#[must_use]
pub fn eval_condition(condition: &Condition, view: &Value) -> bool {
    let mut current = view;
    for segment in condition.path.split('.') {
        current = &current[segment];
    }
    *current == condition.equals
}

/// Every launcher run id the agent steps of a definition tree derive
/// (ADR-0026 §7): `step_execution_id(execution_id, step_id)` — deterministic,
/// known even for a step whose journal row has no output yet. The walk
/// tracks the child-execution ids parallel branches and subworkflows run
/// under (`<id>.par.<step>.<index>`, `<id>.sub.<step>`), so the derived ids
/// are the ones the runs were actually created with. Subworkflow references
/// resolve against `resolved` (`name@version` → definition, the pinning the
/// start face froze); an unresolvable reference is skipped — the cancel's
/// run stops stay best-effort.
#[must_use]
pub fn agent_run_ids(
    definition: &WorkflowDefinition,
    execution_id: &str,
    resolved: &BTreeMap<String, WorkflowDefinition>,
) -> Vec<Uuid> {
    let mut out = Vec::new();
    let mut stack: Vec<(Vec<StepDefinition>, String)> =
        vec![(definition.steps.clone(), execution_id.to_string())];
    while let Some((steps, execution_id)) = stack.pop() {
        for step in &steps {
            match &step.kind {
                StepKind::Agent { .. } => {
                    out.push(crate::ids::step_execution_id(&execution_id, &step.id));
                }
                StepKind::Condition { condition } => {
                    stack.push((condition.then.clone(), execution_id.clone()));
                    stack.push((condition.otherwise.clone(), execution_id.clone()));
                }
                StepKind::Parallel { parallel } => {
                    for (index, branch) in parallel.branches.iter().enumerate() {
                        stack.push((
                            branch.clone(),
                            format!("{execution_id}.par.{}.{index}", step.id),
                        ));
                    }
                }
                StepKind::Subworkflow { subworkflow } => {
                    let key = format!("{}@{}", subworkflow.name, subworkflow.version);
                    if let Some(child) = resolved.get(&key) {
                        stack.push((
                            child.steps.clone(),
                            format!("{execution_id}.sub.{}", step.id),
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn step(id: &str, kind: StepKind) -> StepDefinition {
        StepDefinition {
            id: id.to_string(),
            timeout_secs: None,
            attempts: None,
            kind,
        }
    }

    #[test]
    fn the_seven_kinds_round_trip() {
        let def = WorkflowDefinition {
            name: "all-kinds".to_string(),
            version: 1,
            deadline_secs: Some(60),
            steps: vec![
                step(
                    "agent",
                    StepKind::Agent {
                        agent: AgentSpec {
                            harness: "ours".to_string(),
                            prompt: "investigate".to_string(),
                            profile: None,
                            workspace: None,
                        },
                    },
                ),
                step(
                    "act",
                    StepKind::Action {
                        action: ActionSpec {
                            connector: "slack".to_string(),
                            operation: "post".to_string(),
                            params: json!({}),
                        },
                    },
                ),
                step(
                    "timer",
                    StepKind::Wait {
                        wait: WaitSpec::Timer { duration_secs: 5 },
                    },
                ),
                step(
                    "event",
                    StepKind::Wait {
                        wait: WaitSpec::Event {
                            topic: "ci-done".to_string(),
                        },
                    },
                ),
                step(
                    "approve",
                    StepKind::Approval {
                        approval: ApprovalSpec {
                            approver: Uuid::nil(),
                            prompt: "ship?".to_string(),
                        },
                    },
                ),
                step(
                    "branch",
                    StepKind::Condition {
                        condition: ConditionSpec {
                            condition: Condition {
                                path: "steps.triage.output.severity".to_string(),
                                equals: json!("high"),
                            },
                            then: vec![],
                            otherwise: vec![],
                        },
                    },
                ),
                step(
                    "fan",
                    StepKind::Parallel {
                        parallel: ParallelSpec {
                            branches: vec![vec![], vec![]],
                        },
                    },
                ),
                step(
                    "sub",
                    StepKind::Subworkflow {
                        subworkflow: SubworkflowSpec {
                            name: "rollout".to_string(),
                            version: 1,
                            input: json!({}),
                        },
                    },
                ),
            ],
        };
        let text = serde_json::to_string_pretty(&def).unwrap();
        let back: WorkflowDefinition = serde_json::from_str(&text).unwrap();
        assert_eq!(def, back);
        def.validate(None).unwrap();
    }

    #[test]
    fn validation_bites() {
        let dup = WorkflowDefinition {
            name: "dup".to_string(),
            version: 1,
            deadline_secs: None,
            steps: vec![
                step(
                    "same",
                    StepKind::Wait {
                        wait: WaitSpec::Timer { duration_secs: 1 },
                    },
                ),
                step(
                    "same",
                    StepKind::Wait {
                        wait: WaitSpec::Timer { duration_secs: 1 },
                    },
                ),
            ],
        };
        assert!(dup.validate(None).is_err());

        let bad_id = WorkflowDefinition {
            name: "bad".to_string(),
            version: 1,
            deadline_secs: None,
            steps: vec![step(
                "Has_Caps",
                StepKind::Wait {
                    wait: WaitSpec::Timer { duration_secs: 1 },
                },
            )],
        };
        assert!(bad_id.validate(None).is_err());

        let null_condition = WorkflowDefinition {
            name: "null-cond".to_string(),
            version: 1,
            deadline_secs: None,
            steps: vec![step(
                "branch",
                StepKind::Condition {
                    condition: ConditionSpec {
                        condition: Condition {
                            path: "steps.x.output".to_string(),
                            equals: Value::Null,
                        },
                        then: vec![],
                        otherwise: vec![],
                    },
                },
            )],
        };
        assert!(null_condition.validate(None).is_err());
    }

    #[test]
    fn an_unknown_workspace_key_is_refused() {
        // the workspace mirrors the launcher's contract, strict like it:
        // an unknown key never deserializes, so it can never reach a
        // published definition
        let step = json!({
            "id": "implement",
            "kind": "agent",
            "agent": {
                "harness": "ours",
                "prompt": "implement",
                "workspace": {
                    "seed_key": "connectors/github/snapshots/abc.tar.gz",
                    "seed_sha256": "abc",
                    "change_set_path": ".aioverload/changes.json",
                    "surprise": true
                }
            }
        });
        assert!(
            serde_json::from_value::<StepDefinition>(step).is_err(),
            "an unknown workspace key is refused at deserialization"
        );
        let valid = json!({
            "id": "implement",
            "kind": "agent",
            "agent": {
                "harness": "ours",
                "prompt": "implement",
                "workspace": {
                    "seed_key": "connectors/github/snapshots/abc.tar.gz",
                    "seed_sha256": "abc",
                    "change_set_path": ".aioverload/changes.json"
                }
            }
        });
        assert!(serde_json::from_value::<StepDefinition>(valid).is_ok());
    }

    #[test]
    fn agent_run_ids_track_the_child_executions() {
        let agent = |id: &str| {
            step(
                id,
                StepKind::Agent {
                    agent: AgentSpec {
                        harness: "ours".to_string(),
                        prompt: "work".to_string(),
                        profile: None,
                        workspace: None,
                    },
                },
            )
        };
        let child = WorkflowDefinition {
            name: "child".to_string(),
            version: 1,
            deadline_secs: None,
            steps: vec![agent("sub-agent")],
        };
        let definition = WorkflowDefinition {
            name: "tree".to_string(),
            version: 1,
            deadline_secs: None,
            steps: vec![
                agent("top"),
                step(
                    "branch",
                    StepKind::Condition {
                        condition: ConditionSpec {
                            condition: Condition {
                                path: "input.x".to_string(),
                                equals: json!(1),
                            },
                            then: vec![agent("then-agent")],
                            otherwise: vec![agent("else-agent")],
                        },
                    },
                ),
                step(
                    "fan",
                    StepKind::Parallel {
                        parallel: ParallelSpec {
                            branches: vec![vec![agent("par-agent")]],
                        },
                    },
                ),
                step(
                    "sub",
                    StepKind::Subworkflow {
                        subworkflow: SubworkflowSpec {
                            name: "child".to_string(),
                            version: 1,
                            input: json!({}),
                        },
                    },
                ),
                step(
                    "wait",
                    StepKind::Wait {
                        wait: WaitSpec::Timer { duration_secs: 1 },
                    },
                ),
            ],
        };
        let resolved = BTreeMap::from([("child@1".to_string(), child)]);
        let run_ids = agent_run_ids(&definition, "exec-1", &resolved);
        let expected: std::collections::HashSet<Uuid> = [
            crate::ids::step_execution_id("exec-1", "top"),
            crate::ids::step_execution_id("exec-1", "then-agent"),
            crate::ids::step_execution_id("exec-1", "else-agent"),
            crate::ids::step_execution_id("exec-1.par.fan.0", "par-agent"),
            crate::ids::step_execution_id("exec-1.sub.sub", "sub-agent"),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            run_ids
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            expected,
            "every agent step derives its run id under the execution it really runs in"
        );
        // an unresolvable subworkflow is skipped, never a panic
        let run_ids = agent_run_ids(&definition, "exec-1", &BTreeMap::new());
        assert_eq!(run_ids.len(), 4);
    }

    #[test]
    fn conditions_evaluate_against_the_view() {
        let view = json!({
            "input": {"severity": "high"},
            "steps": {"triage": {"status": "success", "output": {"severity": "high"}}}
        });
        let hit = Condition {
            path: "steps.triage.output.severity".to_string(),
            equals: json!("high"),
        };
        assert!(eval_condition(&hit, &view));
        let miss = Condition {
            path: "steps.triage.output.severity".to_string(),
            equals: json!("low"),
        };
        assert!(!eval_condition(&miss, &view));
        let missing = Condition {
            path: "steps.ghost.output".to_string(),
            equals: json!("anything"),
        };
        assert!(!eval_condition(&missing, &view));
    }
}
