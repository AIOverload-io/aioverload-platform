//! The public contracts of the workitems service (ADR-0025 §9): the DTOs
//! both faces share, the lifecycle events, the record-proposal action
//! payload — and, since ADR-0029 §8, the Project concept's DTOs (the
//! aggregate, membership, repository references) and its six lifecycle
//! events. Provider-neutral — no vendor or internal types leak into the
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
    /// The project the item is filed under (ADR-0029 §5): `None` only for
    /// a legacy unfiled item (the §11 transition) — every item created
    /// since M4 carries one, and a filed item never moves projects.
    pub project_id: Option<Uuid>,
    /// The external reference of an imported item (ADR-0035 R1) — `None`
    /// for a platform-native item.
    #[serde(default)]
    pub external_ref: Option<ExternalWorkItemRef>,
    /// When the item was created.
    pub created_at: DateTime<Utc>,
    /// When the item was last updated.
    pub updated_at: DateTime<Utc>,
}

/// The provider-neutral external reference of an imported work item
/// (ADR-0033 §4, realized by ADR-0035 R1): which external issue the item
/// mirrors. Stored 1:1 beside the item; the internal UUID stays
/// authoritative. Labels are data only — stored and displayed, never
/// routed on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalWorkItemRef {
    /// The provider tag — the connector segment on the action wire,
    /// provider-neutral by contract (ADR-0033 §4).
    pub provider: String,
    /// The opaque repository catalog key — the single join point with the
    /// connector's provider catalog (the SAME key space as
    /// `project_repositories.key`).
    pub repository_key: String,
    /// The provider's stable id of the issue (never reused by the
    /// provider — the number is display, this is identity).
    pub external_id: String,
    /// The provider's display number (e.g. `42`).
    pub external_number: String,
    /// The issue's display URL.
    pub url: String,
    /// The provider's labels, as data.
    #[serde(default)]
    pub labels: Vec<String>,
    /// The provider's last-update timestamp of the issue — the freshness
    /// authority of the upsert's atomic guard (never the platform clock).
    pub external_updated_at: DateTime<Utc>,
}

/// The provider event one import upsert carries (ADR-0035 §6): the four
/// issue events of the connector's import trigger family. The event names
/// the appended external activity; a first delivery of any kind upserts
/// (a missed `opened` is self-healing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExternalWorkItemEvent {
    /// The issue was opened.
    Opened,
    /// The issue was edited.
    Edited,
    /// The issue was closed.
    Closed,
    /// The issue was reopened.
    Reopened,
}

/// The payload of the NATS-only `import_external` command (ADR-0035 §3):
/// one external issue to upsert. The reporter is NEVER a payload field —
/// it is the authenticated machine proof subject; the project is never a
/// payload field either — it resolves from the registered
/// `repository_key` (§4). Bounds are enforced at the ops layer (the
/// schema documents them); unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalWorkItemUpsert {
    /// The provider tag (a non-empty slug without `/` or whitespace).
    #[schemars(length(min = 1, max = 255))]
    pub provider: String,
    /// The opaque repository catalog key the issue belongs to (a non-empty
    /// slug without `/` or whitespace) — resolves the project.
    #[schemars(length(min = 1, max = 255))]
    pub repository_key: String,
    /// The provider's stable id of the issue.
    #[schemars(length(min = 1, max = 255))]
    pub external_id: String,
    /// The provider's display number.
    #[schemars(length(min = 1, max = 64))]
    pub external_number: String,
    /// The issue's display URL (http/https).
    #[schemars(length(min = 1, max = 2048))]
    pub url: String,
    /// The provider's labels, as data (≤ 50 entries, each 1–100 chars).
    #[serde(default)]
    #[schemars(length(max = 50))]
    pub labels: Vec<String>,
    /// The provider's last-update timestamp — the freshness authority.
    pub external_updated_at: DateTime<Utc>,
    /// The issue title (1–500 chars) — becomes the Story's title.
    #[schemars(length(min = 1, max = 500))]
    pub title: String,
    /// The issue body (≤ 64 KiB) — becomes the Story's description.
    #[serde(default)]
    #[schemars(length(max = 65536))]
    pub description: String,
    /// The provider event this delivery carries.
    pub event: ExternalWorkItemEvent,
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
    /// The project the item is filed under (ADR-0029 §5, M4): REQUIRED —
    /// an absent, unknown or archived project is refused (422); the caller
    /// must be the project's owner, a member or an org-admin (the
    /// `project_member_allowed` ops predicate, audited).
    #[serde(default)]
    pub project_id: Option<Uuid>,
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
    /// The project filing (ADR-0029 §5, M4): may file a legacy unfiled
    /// item exactly once (`project_id` NULL → set, the same membership
    /// predicate as the create, audited); an already-filed item never
    /// moves — cross-project moves are a v1 non-goal (422). `None` leaves
    /// the filing untouched.
    #[serde(default)]
    pub project_id: Option<Uuid>,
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
    /// (active, `agent_id == assignee`, `delegator == reporter` or the
    /// caller themselves — a project member assigns with their own
    /// delegation, ADR-0029 §4 R0), never a bearer.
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

// ---------------------------------------------------------------------------
// The Project concept (ADR-0029 §2/§8) — the aggregate root, its membership
// and its repository references, as both faces' shared DTOs.
// ---------------------------------------------------------------------------

/// One project (ADR-0029 §2): the aggregate root — display metadata, the
/// owner and the status machine. The stable identity is the id; names are
/// NOT unique (display only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Project {
    /// The project id — caller-supplied or `Uuid::now_v7()` at the ops
    /// layer (the item pattern); the DB never generates ids.
    pub id: Uuid,
    /// The display name.
    pub name: String,
    /// The display description.
    pub description: String,
    /// The owner (an iam principal, no FK — cross-service, like
    /// `reporter_id`). Rides the `owner` attribute arm; never duplicated
    /// into the member rows.
    pub owner_id: Uuid,
    /// The status: `active` or `archived` — archive is reversible,
    /// deletion does not exist in v1.
    pub status: String,
    /// When the project was created.
    pub created_at: DateTime<Utc>,
    /// When the project was last updated — the edit face's
    /// first-writer-wins version.
    pub updated_at: DateTime<Utc>,
}

/// One project membership row (ADR-0029 §2): idempotent by
/// `(project_id, principal_id)`, no role column in v1. A member may be a
/// human or an agent principal (attribution/visibility only — membership
/// never substitutes for a delegation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectMember {
    /// The project.
    pub project_id: Uuid,
    /// The member principal.
    pub principal_id: Uuid,
    /// Who added the member — the first writer; a replayed add never
    /// moves it.
    pub added_by: Uuid,
    /// When the membership was created.
    pub created_at: DateTime<Utc>,
}

/// One project repository reference (ADR-0029 §3): the business axis —
/// which repositories belong to which project. The opaque key is the
/// single join point with the connector's provider catalog; the reference
/// fields are display only, never authoritative, never used for calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectRepository {
    /// The project.
    pub project_id: Uuid,
    /// The opaque catalog key — project-scoped, the SAME key space as the
    /// connector catalog, shape-validated at registration (a non-empty
    /// slug without `/` or whitespace).
    pub key: String,
    /// The provider tag — the connector segment on the action wire
    /// (the v1 provider axis; provider-neutral, like every committed
    /// contract).
    pub provider: String,
    /// The `owner/repo` display reference.
    pub external_ref: Option<String>,
    /// The display URL.
    pub url: Option<String>,
    /// Who registered the reference — the first writer; a replayed
    /// registration never moves it.
    pub added_by: Uuid,
    /// When the reference was registered.
    pub created_at: DateTime<Utc>,
}

/// `POST /v0/projects` — create a project. The create is human-only
/// (agents never self-organize, ADR-0029 §4) — the ops-layer predicate
/// with audited denials, beside the Cedar signed-in contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct CreateProjectRequest {
    /// The project id, when the caller supplies one (the NATS face's
    /// subject id, for idempotence); generated when absent. A create with
    /// an id that already exists replays the existing row.
    #[serde(default)]
    pub id: Option<Uuid>,
    /// The display name (display only — names are not unique).
    pub name: String,
    /// The display description.
    #[serde(default)]
    pub description: String,
}

/// `POST /v0/projects/{id}/edit` — edit a project's mutable metadata,
/// first-writer-wins on the version the caller saw: only the writer
/// holding the row's current `updated_at` wins; a lost race with the same
/// content replays, with different content conflicts. The optional owner
/// transfer is org-admin only (ADR-0029 §8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct EditProjectRequest {
    /// The display name.
    pub name: String,
    /// The display description.
    #[serde(default)]
    pub description: String,
    /// The new owner, when transferring ownership — an org-admin-only
    /// change (audited denial otherwise); `None` leaves the owner
    /// untouched.
    #[serde(default)]
    pub owner_id: Option<Uuid>,
    /// The `updated_at` version the caller saw — the first-writer-wins
    /// guard.
    pub expected_updated_at: DateTime<Utc>,
}

/// `POST /v0/projects/{id}/members` — add a project member. Idempotent by
/// the composite primary key: the first writer's row wins, a replayed add
/// returns the existing row unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct AddProjectMemberRequest {
    /// The principal to add — a human or an agent principal.
    pub principal_id: Uuid,
}

/// `POST /v0/projects/{id}/members/remove` — remove a project member;
/// absent-tolerant (a re-run replays).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct RemoveProjectMemberRequest {
    /// The principal to remove.
    pub principal_id: Uuid,
}

/// `POST /v0/projects/{id}/repositories` — register a project's repository
/// reference (the business axis, ADR-0029 §3). The key is shape-validated
/// (the connector's own slug rule) but never validated against the
/// connector: drift fails closed at effect time. Idempotent by
/// `(project, key)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct AddProjectRepositoryRequest {
    /// The opaque catalog key — the single join point with the connector's
    /// provider catalog (SAME key space).
    pub key: String,
    /// The provider tag — the connector segment on the action wire.
    pub provider: String,
    /// The `owner/repo` display reference — never authoritative.
    #[serde(default)]
    pub external_ref: Option<String>,
    /// The display URL.
    #[serde(default)]
    pub url: Option<String>,
}

/// `POST /v0/projects/{id}/repositories/remove` — remove a project's
/// repository reference; absent-tolerant (a re-run replays). The reference
/// row is a business fact — removing it is the only local change there is
/// (no v1 synchronization with the provider).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct RemoveProjectRepositoryRequest {
    /// The opaque catalog key of the reference to remove.
    pub key: String,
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

/// `workitems.v0.project.created` — a project was created (ADR-0029 §9).
/// Best-effort like every lifecycle event; the DB stays the truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectCreated {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The owner.
    pub owner_id: Uuid,
}

/// `workitems.v0.project.status_changed` — a project was archived or
/// restored (ADR-0029 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectStatusChanged {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The previous status.
    pub from: String,
    /// The new status.
    pub to: String,
}

/// `workitems.v0.project_member.added` — a principal joined a project
/// (ADR-0029 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectMemberAdded {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The member principal.
    pub principal_id: Uuid,
}

/// `workitems.v0.project_member.removed` — a principal left a project
/// (ADR-0029 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectMemberRemoved {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The member principal.
    pub principal_id: Uuid,
}

/// `workitems.v0.project_repository.registered` — a repository reference
/// was registered on a project (ADR-0029 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectRepositoryRegistered {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The opaque catalog key — the single join point with the connector's
    /// provider catalog.
    pub key: String,
    /// The provider tag.
    pub provider: String,
}

/// `workitems.v0.project_repository.removed` — a repository reference was
/// removed from a project (ADR-0029 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectRepositoryRemoved {
    /// The project id (the correlation root).
    pub project_id: Uuid,
    /// The opaque catalog key the reference carried.
    pub key: String,
}
