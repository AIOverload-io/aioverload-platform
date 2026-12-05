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
    /// When the item was created.
    pub created_at: DateTime<Utc>,
    /// When the item was last updated.
    pub updated_at: DateTime<Utc>,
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

/// `POST /v0/items/{id}/decide` — the human decision on a proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct DecideRequest {
    /// Approve (`done`) or reject (`ready`).
    pub approved: bool,
    /// An optional comment.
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
