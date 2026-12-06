//! The public contracts of the workitems service (ADR-0025 §9): the DTOs
//! both faces share, the lifecycle events, and the record-proposal action
//! payload. Provider-neutral — no vendor or internal types leak into the
//! committed contracts.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

/// A work-item type, from the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct WorkItemType {
    /// The type name, e.g. `epic` or `story`.
    pub name: String,
    /// The type a parent of this type must have; `None` means root-only.
    pub allowed_parent: Option<String>,
}

/// A work item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct WorkItem {
    /// The item id.
    pub id: Uuid,
    /// The type name.
    pub type_name: String,
    /// The parent item, when any (a story's epic).
    pub parent_id: Option<Uuid>,
    /// The title.
    pub title: String,
    /// The description.
    pub description: String,
    /// The acceptance criteria.
    pub acceptance_criteria: String,
    /// The status (the machine of its type).
    pub status: String,
    /// The reporter — the item's owner for the guard.
    pub reporter_id: Uuid,
    /// The assigned agent principal, when assigned.
    pub assignee_id: Option<Uuid>,
    /// The delegation reference of the current assignment (never a bearer).
    pub delegation_id: Option<Uuid>,
    /// The assignment counter; a new assignment increments it.
    pub assignment_seq: i32,
    /// The current Job (a foreign UUID owned by workflows).
    pub current_job_id: Option<Uuid>,
    /// The current analysis execution (a foreign UUID owned by workflows).
    pub analysis_execution_id: Option<Uuid>,
    /// The provider-neutral repository catalog key the implementation
    /// targets (ADR-0026 §4) — never a URL, never credentials.
    pub target_repo: Option<String>,
    /// The implementation attempt counter; a new implementation intention
    /// increments it.
    pub implementation_seq: i32,
    /// The current implementation Job (a foreign UUID owned by workflows).
    pub implementation_job_id: Option<Uuid>,
    /// The current implementation execution (a foreign UUID owned by
    /// workflows).
    pub implementation_execution_id: Option<Uuid>,
    /// The provider-neutral reference of the latest completed
    /// implementation attempt, filled at read time — `None` while no
    /// attempt completed.
    pub current_pr: Option<CurrentPr>,
    /// When the item was created.
    pub created_at: DateTime<Utc>,
    /// When the item was last updated.
    pub updated_at: DateTime<Utc>,
}

/// The provider-neutral pull-request reference of a completed
/// implementation attempt (ADR-0026 §6): an opaque provider tag, the URL
/// and the provider's own reference — workitems never interprets them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct CurrentPr {
    /// The opaque provider tag — the publishing connector's id.
    pub provider: String,
    /// The pull request URL.
    pub url: String,
    /// The opaque provider reference (e.g. the PR number as text).
    #[serde(rename = "ref")]
    pub pr_ref: String,
}

/// One implementation attempt (ADR-0026 §1): inserted at decide time with
/// the canonical start input, completed first-writer-wins by the
/// record-implementation effect. Visible from decide time, the PR fields
/// null while in flight.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ImplementationAttempt {
    /// The attempt id.
    pub id: Uuid,
    /// The item the attempt implements.
    pub work_item_id: Uuid,
    /// The effect id (the record-implementation step-execution id) — the
    /// dedup key.
    pub effect_id: Uuid,
    /// The implementation execution (a foreign UUID owned by workflows).
    pub execution_id: Uuid,
    /// The canonical serialized start input, persisted at decide time —
    /// the exact value the start command carried.
    pub input: Value,
    /// The launcher run that implemented, when the attempt completed.
    pub run_id: Option<Uuid>,
    /// The opaque provider tag, when the attempt completed.
    pub pr_provider: Option<String>,
    /// The pull request URL, when the attempt completed.
    pub pr_url: Option<String>,
    /// The opaque provider reference, when the attempt completed.
    pub pr_ref: Option<String>,
    /// The base commit the attempt started from, when completed.
    pub base_sha: Option<String>,
    /// The branch the attempt published, when completed.
    pub branch: Option<String>,
    /// When the attempt was decided.
    pub created_at: DateTime<Utc>,
}

/// An agent proposal: the structured result of one analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Proposal {
    /// The proposal id.
    pub id: Uuid,
    /// The item it proposes for.
    pub work_item_id: Uuid,
    /// The effect id (the step-execution id of the record-proposal action) —
    /// the dedup key.
    pub effect_id: Uuid,
    /// The launcher run that produced it, when known.
    pub run_id: Option<Uuid>,
    /// A short summary.
    pub summary: String,
    /// The proposal body (the agent's analysis text).
    pub body: String,
    /// When it was recorded.
    pub created_at: DateTime<Utc>,
}

/// One activity row: an append-only record of a state change or decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Activity {
    /// The activity id.
    pub id: i64,
    /// The item it belongs to.
    pub work_item_id: Uuid,
    /// What happened, e.g. `created`, `assigned`, `status_changed`,
    /// `proposal_recorded`, `decided`, `analysis_failed`.
    pub kind: String,
    /// Who did it, when a principal did.
    pub actor_id: Option<Uuid>,
    /// The structured detail.
    pub detail: Value,
    /// When it happened.
    pub created_at: DateTime<Utc>,
}

/// `POST /v0/items` — create a work item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct CreateItemRequest {
    /// The item id, when the caller supplies one (the NATS face's subject
    /// id, for idempotence); generated when absent.
    #[serde(default)]
    pub id: Option<Uuid>,
    /// The type name (`epic` or `story`).
    pub type_name: String,
    /// The parent item (required for a story, forbidden for an epic).
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    /// The title.
    pub title: String,
    /// The description.
    #[serde(default)]
    pub description: String,
    /// The acceptance criteria.
    #[serde(default)]
    pub acceptance_criteria: String,
    /// The provider-neutral repository catalog key the implementation
    /// targets (ADR-0026 §4) — an opaque key, never a URL.
    #[serde(default)]
    pub target_repo: Option<String>,
}

/// `POST /v0/items/{id}/edit` — edit an item's mutable fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct EditItemRequest {
    /// The title.
    pub title: String,
    /// The description.
    #[serde(default)]
    pub description: String,
    /// The acceptance criteria.
    #[serde(default)]
    pub acceptance_criteria: String,
    /// The provider-neutral repository catalog key the implementation
    /// targets (ADR-0026 §4) — an opaque key, never a URL.
    #[serde(default)]
    pub target_repo: Option<String>,
}

/// `POST /v0/items/{id}/reparent` — re-parent an item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ReparentRequest {
    /// The new parent (a story's epic); `None` detaches (epics only).
    #[serde(default)]
    pub parent_id: Option<Uuid>,
}

/// `POST /v0/items/{id}/assign` — assign an item to an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct AssignItemRequest {
    /// The agent principal to assign.
    pub assignee_id: Uuid,
    /// The delegation reference — validated through iam introspection
    /// (active, `agent_id == assignee`, `delegator == reporter`), never a
    /// bearer.
    pub delegation_id: Uuid,
}

/// `POST /v0/items/{id}/decide` — the human decision (ADR-0026 §1): at
/// `in_review`, approve starts the implementation and reject returns to
/// `ready`; at `pr_review`, approve marks the Story `done` (the human's
/// attestation the PR was merged or accepted) and reject — with the
/// required review comment — starts a new implementation attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct DecideRequest {
    /// Approve or reject — the meaning of the verdict depends on the
    /// status decided at.
    pub approved: bool,
    /// The decision comment. Required non-empty (trimmed) on a rejection
    /// at `pr_review`: it is the review feedback handed to the new
    /// implementation attempt's prompt.
    #[serde(default)]
    pub comment: String,
}

/// `POST /v0/items/{id}/transition` — a manual status transition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct TransitionRequest {
    /// The target status.
    pub to: String,
}

/// The payload of the terminal `record-proposal` action step — the params
/// the refinement workflow templates (`${input.work_item_id}`,
/// `${steps.analyze.output.run_id}`, `${steps.analyze.output.text}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct RecordProposalParams {
    /// The item the proposal is for.
    pub work_item_id: Uuid,
    /// The launcher run that produced the analysis, when known.
    #[serde(default)]
    pub run_id: Option<Uuid>,
    /// A short summary.
    #[serde(default)]
    pub summary: String,
    /// The proposal body (the agent's analysis text).
    pub body: String,
}

/// The payload of the terminal `record-implementation` action step
/// (ADR-0026 §6) — the params the implementation workflow templates from
/// the publish step's output. The reference is provider-neutral; the
/// numeric provider ids stay in the connector's journal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct RecordImplementationParams {
    /// The item the implementation is for.
    pub work_item_id: Uuid,
    /// The launcher run that implemented the change.
    pub run_id: Uuid,
    /// The opaque provider tag — the publishing connector's id.
    pub provider: String,
    /// The pull request URL.
    pub url: String,
    /// The opaque provider reference (e.g. the PR number as text). The
    /// publish step outputs the number as a JSON number; the wire accepts
    /// both and stores text.
    #[serde(rename = "ref", deserialize_with = "string_or_number")]
    pub pr_ref: String,
    /// The base commit the attempt started from.
    #[serde(default)]
    pub base_sha: String,
    /// The branch the attempt published.
    #[serde(default)]
    pub branch: String,
}

/// Accepts a JSON string or number and keeps text — the publish step's
/// `number` output is a JSON number, the attempt's `pr_ref` is text.
fn string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => Ok(text),
        serde_json::Value::Number(number) => Ok(number.to_string()),
        other => Err(serde::de::Error::custom(format!(
            "expected a string or a number, got {other}"
        ))),
    }
}

/// `workitems.v0.implementation.recorded` — an implementation attempt
/// completed with its provider-neutral PR reference (ADR-0026 §6).
/// Best-effort like every lifecycle event; the DB stays the truth.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ImplementationRecorded {
    /// The item id (the correlation root).
    pub work_item_id: Uuid,
    /// The attempt id.
    pub attempt_id: Uuid,
    /// The effect id (the dedup key).
    pub effect_id: Uuid,
    /// The launcher run that implemented the change.
    pub run_id: Uuid,
    /// The opaque provider tag.
    pub pr_provider: String,
    /// The pull request URL.
    pub pr_url: String,
    /// The opaque provider reference.
    pub pr_ref: String,
}

/// `workitems.v0.item.created` — an item was created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ItemCreated {
    /// The item id (the correlation root).
    pub work_item_id: Uuid,
    /// The type name.
    pub type_name: String,
    /// The reporter.
    pub reporter_id: Uuid,
}

/// `workitems.v0.item.assigned` — an item was assigned to an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ItemAssigned {
    /// The item id (the correlation root).
    pub work_item_id: Uuid,
    /// The assignee agent.
    pub assignee_id: Uuid,
    /// The new assignment counter.
    pub assignment_seq: i32,
    /// The Job the assignment started.
    pub job_id: Uuid,
}

/// `workitems.v0.item.status_changed` — an item's status changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ItemStatusChanged {
    /// The item id (the correlation root).
    pub work_item_id: Uuid,
    /// The previous status.
    pub from: String,
    /// The new status.
    pub to: String,
}

/// `workitems.v0.proposal.recorded` — a proposal was recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProposalRecorded {
    /// The item id (the correlation root).
    pub work_item_id: Uuid,
    /// The proposal id.
    pub proposal_id: Uuid,
    /// The effect id (the dedup key).
    pub effect_id: Uuid,
}
