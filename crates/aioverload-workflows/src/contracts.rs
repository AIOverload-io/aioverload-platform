//! The API contracts of the dual face (ADR-0013): the request and response
//! types for definition publish, execution start/signal/cancel/query and
//! approval decision, plus the effect command contracts the interpreter
//! publishes. Pure data with JSON Schemas — no engine types anywhere.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::definition::WorkflowDefinition;

/// `POST /v0/definitions` — publish a new immutable definition version.
/// The definition carries its own `(name, version)`; publishing an existing
/// version conflicts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct PublishDefinitionRequest {
    /// The definition to publish.
    pub definition: WorkflowDefinition,
}

/// The published-definition acknowledgement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct PublishedDefinition {
    /// The definition name.
    pub name: String,
    /// The published version.
    pub version: u32,
    /// The lowercase hex sha256 of the canonical definition JSON.
    pub sha256: String,
}

/// A published definition as listed/read (the registry row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct DefinitionRecord {
    /// The definition name.
    pub name: String,
    /// The published version.
    pub version: u32,
    /// The lowercase hex sha256 of the canonical definition JSON.
    pub sha256: String,
    /// The definition itself.
    pub definition: WorkflowDefinition,
    /// When it was published.
    pub published_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /v0/executions` — start an execution of a published definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct StartExecutionRequest {
    /// The definition name.
    pub name: String,
    /// The definition version to pin.
    pub version: u32,
    /// The execution id — the WorkflowExecution's id, a UUID (ADR-0017), so
    /// it can ride the launcher run face's `workflow_execution_id`
    /// coordinate; generated when absent. Supplying it makes the start
    /// idempotent: a retry replays the existing execution.
    #[serde(default)]
    pub execution_id: Option<String>,
    /// The input data of the execution.
    #[serde(default)]
    pub input: Value,
    /// The Job this execution belongs to (ADR-0017: one WorkflowExecution
    /// per Job); carried through to agent steps.
    #[serde(default)]
    pub job_id: Option<Uuid>,
    /// The causal root (the WorkItem); generated when absent.
    #[serde(default)]
    pub correlation_id: Option<Uuid>,
    /// What caused this execution; defaults to the correlation root.
    #[serde(default)]
    pub causation_id: Option<Uuid>,
}

/// The start acknowledgement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct StartedExecution {
    /// The execution id (the engine's workflow id).
    pub execution_id: String,
    /// The pinned definition name.
    pub name: String,
    /// The pinned definition version.
    pub version: u32,
    /// Whether this start replayed an existing execution (idempotent
    /// redelivery) rather than creating one.
    pub replayed: bool,
}

/// `POST /v0/executions/{id}/signals` — deliver an external event to a
/// waiting `wait` event step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct SignalRequest {
    /// The topic the execution's `wait` event step listens on.
    pub topic: String,
    /// The event payload.
    #[serde(default)]
    pub payload: Value,
}

/// `POST /v0/executions/{id}/approvals/decide` — decide a pending approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct DecideApprovalRequest {
    /// The approval step being decided.
    pub step_id: String,
    /// Approve or reject.
    pub approved: bool,
    /// An optional comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// The decision receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ApprovalDecision {
    /// The execution decided.
    pub execution_id: String,
    /// The step decided.
    pub step_id: String,
    /// The recorded decision.
    pub approved: bool,
    /// The verified principal the guard attributed the decision to.
    pub decided_by: Uuid,
    /// An optional comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// The business-terminal status of an execution (the engine's own terminal
/// states — `cancelled`, `error` — stay engine-level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    /// Every step ran to its success.
    Completed,
    /// A step failed deterministically.
    Failed,
    /// An approval was rejected.
    Rejected,
    /// A wait or approval timed out.
    TimedOut,
}

/// The workflow result: the business outcome plus the final context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ExecutionOutcome {
    /// The execution id.
    pub execution_id: String,
    /// The business-terminal status.
    pub status: OutcomeStatus,
    /// The final execution view (`input` + every step record).
    pub context: Value,
    /// Why it failed, when it did.
    pub error: Option<String>,
}

/// The status of one step record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// The step succeeded.
    Success,
    /// The step failed deterministically.
    Failed,
    /// The step's wait timed out.
    TimedOut,
    /// The approval was granted.
    Approved,
    /// The approval was refused.
    Rejected,
}

/// One step's record in the execution context — and, for effect steps, the
/// engine step's recorded output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct StepRecordOut {
    /// The definition step id.
    pub step_id: String,
    /// The deterministic step-execution id.
    pub step_execution_id: Uuid,
    /// How the step ended.
    pub status: StepStatus,
    /// The step's output data.
    pub output: Value,
    /// The engine attempt that produced this record (1-based).
    pub attempt: u32,
}

/// The execution view returned by the query face: the registry projection
/// plus the engine's authoritative status and, when finished, the outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ExecutionView {
    /// The execution id.
    pub execution_id: String,
    /// The pinned definition name.
    pub name: String,
    /// The pinned definition version.
    pub version: u32,
    /// The owning principal (the starter); `None` for engine-side child
    /// executions, which inherit the root's ownership.
    pub owner_id: Option<Uuid>,
    /// The Job this execution belongs to, when given at start.
    pub job_id: Option<Uuid>,
    /// The causal root.
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
    /// The engine's authoritative status (`pending`, `enqueued`, `success`,
    /// `error`, `cancelled`, …), lowercased.
    pub status: String,
    /// The business outcome, once the workflow finished successfully.
    pub outcome: Option<ExecutionOutcome>,
    /// When the execution was started.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// One step of the execution's journal, as the engine recorded it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct StepExecutionView {
    /// The engine step ordinal.
    pub step_id: i32,
    /// The recorded step name (`step:<id>` for effect steps, `DBOS.sleep` /
    /// `DBOS.recv` for durable waits, the child workflow name for child
    /// calls).
    pub name: String,
    /// The recorded output, when present.
    pub output: Option<Value>,
    /// The recorded error, when present.
    pub error: Option<String>,
    /// The child execution id, when this step was a child workflow call.
    pub child_execution_id: Option<String>,
    /// When the step started.
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the step completed.
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The full execution detail: the view plus its step journal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ExecutionDetail {
    /// The execution view.
    pub view: ExecutionView,
    /// The step journal, in execution order.
    pub steps: Vec<StepExecutionView>,
    /// The child executions (parallel branches, subworkflows).
    pub children: Vec<ExecutionView>,
}

/// The `workflows.v0.execution.started` lifecycle event payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ExecutionStarted {
    /// The execution id.
    pub execution_id: String,
    /// The pinned definition name.
    pub name: String,
    /// The pinned definition version.
    pub version: u32,
    /// The owning principal (the starter).
    pub owner_id: Uuid,
    /// The Job this execution belongs to, when given.
    pub job_id: Option<Uuid>,
    /// The causal root.
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
}

/// The `workflows.v0.execution.completed` lifecycle event payload: the
/// business-terminal outcome of an execution (engine-cancelled executions
/// are queryable but publish no completion event — a documented v0 gap).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ExecutionCompleted {
    /// The execution id.
    pub execution_id: String,
    /// The business-terminal status.
    pub status: OutcomeStatus,
    /// Why it failed, when it did.
    pub error: Option<String>,
    /// The causal root.
    pub correlation_id: Uuid,
    /// What caused this execution.
    pub causation_id: Uuid,
}

/// The payload of a `workflows.v0.action.<step_execution_id>.cmd.invoke`
/// command — the connector-facing effect contract. The terminal connector
/// is out of scope for this slice; the contract is the real boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ActionCommand {
    /// The step execution this command serves — the effect's idempotence
    /// key beside the envelope id.
    pub step_execution_id: Uuid,
    /// The execution the step belongs to.
    pub execution_id: String,
    /// The definition step id.
    pub step_id: String,
    /// The connector call.
    pub action: crate::definition::ActionSpec,
    /// The execution view when the step ran.
    pub context: Value,
}

/// Whether the effect ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    /// The effect executed.
    Success,
    /// The effect failed deterministically (no engine retry).
    Error,
}

/// The outcome of an effect command: mirrored on the correlated outcome
/// event the waiting step reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct EffectOutcome {
    /// Success or deterministic error.
    pub status: EffectStatus,
    /// The effect's result data.
    pub result: Value,
    /// Why it failed, when it did.
    pub error: Option<String>,
}

/// The payload of an `approval.decide` command (both faces share it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct DecideCommand {
    /// The approval step being decided.
    pub step_id: String,
    /// Approve or reject.
    pub approved: bool,
    /// An optional comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// The message the approval handler sends to the waiting workflow once the
/// guard has allowed a decision — the payload the approval step receives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ApprovalSignal {
    /// The approval step decided.
    pub step_id: String,
    /// Approve or reject.
    pub approved: bool,
    /// The verified principal the guard attributed the decision to.
    pub decided_by: Uuid,
    /// An optional comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// The launcher run-face create payload, carrying the workflow references
/// of ADR-0017 (`job_id`, `workflow_execution_id`, `step_execution_id`).
/// The launcher accepts all three on both its create faces (HTTP and NATS);
/// the real end-to-end path is proven in the launcher's
/// `workflow_acceptance` suite, and this contract is also covered against a
/// test double in this repo's scenarios.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct AgentRunCommand {
    /// The harness catalog id, e.g. `claude-code` or `ours`.
    pub harness: String,
    /// The task the harness runs.
    pub prompt: String,
    /// The launch profile to use; defaults to the harness id.
    #[serde(default)]
    pub profile: Option<String>,
    /// The Job the run belongs to (ADR-0017).
    pub job_id: Option<Uuid>,
    /// The workflow execution the run belongs to.
    pub workflow_execution_id: Uuid,
    /// The agent step's execution id.
    pub step_execution_id: Uuid,
}
