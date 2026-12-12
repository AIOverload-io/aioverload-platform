//! The HTTP face of the workitems service (ADR-0013, ADR-0025 §9,
//! ADR-0029 §8): item create/get/edit/reparent/assign/decide/transition
//! and the project create/list/read/items/edit/archive/restore plus
//! membership and repository-reference routes — every route guarded
//! deny-by-default with its action/resource contract committed in the
//! OpenAPI document. The handlers are thin adapters over
//! [`crate::ops::Ops`], the operation layer both faces share.
//!
//! | Method | Path | Operation | Action |
//! |--------|------|-----------|--------|
//! | `POST` | `/v0/items` | `create_item` | `workitems.items.create` |
//! | `GET`  | `/v0/items/{id}` | `read_item` | `workitems.items.get` |
//! | `POST` | `/v0/items/{id}/edit` | `edit_item` | `workitems.items.edit` |
//! | `POST` | `/v0/items/{id}/reparent` | `reparent_item` | `workitems.items.edit` |
//! | `POST` | `/v0/items/{id}/assign` | `assign_item` | `workitems.items.assign` |
//! | `POST` | `/v0/items/{id}/decide` | `decide_item` | `workitems.items.decide` |
//! | `POST` | `/v0/items/{id}/transition` | `transition_item` | `workitems.items.transition` |
//! | `POST` | `/v0/projects` | `create_project` | `workitems.projects.create` |
//! | `GET`  | `/v0/projects` | `list_projects` | `workitems.projects.list` |
//! | `GET`  | `/v0/projects/{id}` | `read_project` | `workitems.projects.get` |
//! | `GET`  | `/v0/projects/{id}/items` | `list_project_items` | `workitems.projects.items` |
//! | `POST` | `/v0/projects/{id}/edit` | `edit_project` | `workitems.projects.edit` |
//! | `POST` | `/v0/projects/{id}/archive` | `archive_project` | `workitems.projects.archive` |
//! | `POST` | `/v0/projects/{id}/restore` | `restore_project` | `workitems.projects.restore` |
//! | `POST` | `/v0/projects/{id}/members` | `add_project_member` | `workitems.projects.members_add` |
//! | `POST` | `/v0/projects/{id}/members/remove` | `remove_project_member` | `workitems.projects.members_remove` |
//! | `POST` | `/v0/projects/{id}/repositories` | `add_project_repository` | `workitems.projects.repositories_add` |
//! | `POST` | `/v0/projects/{id}/repositories/remove` | `remove_project_repository` | `workitems.projects.repositories_remove` |

use std::sync::Arc;

use aioverload_iam::authorizer::Authenticated;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::contracts::{
    Activity, AddProjectMemberRequest, AddProjectRepositoryRequest, AssignItemRequest,
    CreateItemRequest, CreateProjectRequest, DecideRequest, EditItemRequest, EditProjectRequest,
    ImplementationAttempt, Project, ProjectMember, ProjectRepository, Proposal,
    RemoveProjectMemberRequest, RemoveProjectRepositoryRequest, ReparentRequest, TransitionRequest,
    WorkItem,
};
use crate::guard::{GuardState, guard_middleware};
use crate::ops::{OpError, Ops};

/// The shared handler state.
pub struct AppState {
    /// The operation layer.
    pub ops: Arc<Ops>,
}

/// One API error body.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response.
#[derive(Debug)]
pub enum ApiError {
    /// The named resource does not exist.
    NotFound(String),
    /// The id exists with different content, or the transition/decision conflicts.
    Conflict(String),
    /// The request is malformed or an invariant is violated.
    BadRequest(String),
    /// A dependency refused (the delegation validation).
    Denied(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl From<OpError> for ApiError {
    fn from(error: OpError) -> Self {
        match error {
            OpError::NotFound(m) => ApiError::NotFound(m),
            OpError::Conflict(m) => ApiError::Conflict(m),
            OpError::BadRequest(m) => ApiError::BadRequest(m),
            OpError::Denied(m) => ApiError::Denied(m),
            OpError::Internal(m) => ApiError::Internal(m),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Denied(m) => (StatusCode::FORBIDDEN, m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
        };
        (status, Json(ErrorDto { error: message })).into_response()
    }
}

/// The item detail: the item, its proposals, its activity and its
/// implementation attempts.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ItemDetail {
    /// The item.
    pub item: WorkItem,
    /// Its proposals.
    pub proposals: Vec<Proposal>,
    /// Its activity history.
    pub activity: Vec<Activity>,
    /// Its implementation attempts — visible from decide time, the PR
    /// fields null while in flight.
    pub attempts: Vec<ImplementationAttempt>,
}

/// The project detail (ADR-0029 §8): the project, its members and its
/// repository references — the reply shape of the project read and of
/// every project mutation, on both faces.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProjectDetail {
    /// The project.
    pub project: Project,
    /// Its members, oldest first — the owner never among them (the owner
    /// arm rides the attributes, §2).
    pub members: Vec<ProjectMember>,
    /// Its repository references, oldest first.
    pub repositories: Vec<ProjectRepository>,
}

/// Creates a work item. The guard's Cedar contract is signed-in (a
/// to-be-created resource has no resolvable id, so no attribute arm could
/// fire); since ADR-0029 §5 (M4) the create is membership-gated by the
/// `project_member_allowed` ops predicate beside it — the caller must be
/// the project's owner, a member or an org-admin, denials audited, shared
/// with the NATS face (the B1 precedent). The `project_id` is required:
/// absent, unknown or archived projects are refused (422).
#[utoipa::path(
    post,
    path = "/v0/items",
    operation_id = "create_item",
    tag = "items",
    request_body = CreateItemRequest,
    responses(
        (status = 201, description = "The item was created", body = WorkItem),
        (status = 400, description = "A hierarchy invariant is violated, or the project is absent, unknown or archived (422 semantics)", body = ErrorDto),
        (status = 403, description = "Denied by the guard, or the caller is not a project member (audited)", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.create",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "literal", "id": "new"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn create_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<CreateItemRequest>,
) -> Result<(StatusCode, Json<WorkItem>), ApiError> {
    // the membership gate narrows on the guard-verified roles — the
    // iam-server admin-vs-caller pattern; the predicate itself lives in
    // the ops layer, shared with the NATS face and audited there
    let item = state
        .ops
        .create_item(&request, caller.id, caller.roles.contains("org-admin"))
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(item)))
}

/// Reads one item with its proposals and activity. Since the Project v1
/// members amendment (ADR-0029 §4, R0) the read admits the reporter
/// (owner), the filing project's members and the org-admin — a filed item
/// is readable by everyone who may work on it; an unfiled legacy item
/// resolves an empty member set, so only the reporter and the org-admin
/// read it (the members arm can only deny there).
#[utoipa::path(
    get,
    path = "/v0/items/{id}",
    operation_id = "read_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    responses(
        (status = 200, description = "The item detail", body = ItemDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.get",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn read_item(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ItemDetail>, ApiError> {
    let (item, proposals, activity, attempts) =
        state.ops.item_detail(id).await.map_err(ApiError::from)?;
    Ok(Json(ItemDetail {
        item,
        proposals,
        activity,
        attempts,
    }))
}

/// Edits an item's mutable fields — and, since ADR-0029 §5 (M4), may file
/// a legacy unfiled item exactly once: the `project_id` moves only from
/// NULL to a value, the same membership predicate as the create gating
/// the filing (audited); an already-filed item never moves (cross-project
/// moves are a v1 non-goal, 422).
#[utoipa::path(
    post,
    path = "/v0/items/{id}/edit",
    operation_id = "edit_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = EditItemRequest,
    responses(
        (status = 200, description = "The item was edited", body = WorkItem),
        (status = 400, description = "The filing would break the one-project hierarchy, moves a filed item, or names an unknown/archived project (422 semantics)", body = ErrorDto),
        (status = 403, description = "Denied by the guard, or the filing caller is not a project member (audited)", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.edit",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn edit_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<EditItemRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    // the filing's membership gate narrows on the guard-verified roles,
    // in the ops layer — audited denial, identical on both faces
    let item = state
        .ops
        .edit_item(id, &request, caller.id, caller.roles.contains("org-admin"))
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// Re-parents an item.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/reparent",
    operation_id = "reparent_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = ReparentRequest,
    responses(
        (status = 200, description = "The item was re-parented", body = WorkItem),
        (status = 400, description = "A hierarchy invariant is violated", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.edit",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn reparent_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<ReparentRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    let item = state
        .ops
        .reparent_item(id, &request, caller.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// Assigns an item to an agent. The guard admits the reporter (owner), the
/// filing project's members and the org-admin (ADR-0029 §4, R0); the
/// delegation validation then requires the delegation's delegator to be the
/// reporter OR the caller themselves — a member assigns with their OWN
/// delegation, the reporter's delegation stays valid for the reporter and
/// the org-admin (the legacy path), and nobody can ride a third party's
/// delegation (the introspection read fails closed for a non-party caller,
/// and the delegator check refuses the rest).
#[utoipa::path(
    post,
    path = "/v0/items/{id}/assign",
    operation_id = "assign_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = AssignItemRequest,
    responses(
        (status = 200, description = "The item was assigned and the refinement started", body = WorkItem),
        (status = 400, description = "The item's project is archived — assignment is refused, the reason in an activity row (422 semantics)", body = ErrorDto),
        (status = 403, description = "Denied by the guard or the delegation validation", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The item is not ready, or was assigned concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.assign",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn assign_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(request): Json<AssignItemRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    // the delegation introspection rides the caller's own bearer: iam's
    // owner-gated route admits the delegator (the reporter), never a service
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError::Denied("the assignment requires the caller's bearer token".to_string())
        })?;
    let item = state
        .ops
        .assign_item(id, &request, caller.id, bearer)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// Decides a proposal (ADR-0026 §1): at `in_review`, approve starts the
/// implementation and reject returns to `ready`; at `pr_review`, approve
/// marks the Story `done` and reject — with the required review comment —
/// starts a new implementation attempt. The guard admits the reporter
/// (owner), the filing project's members and the org-admin (ADR-0029 §4,
/// R0); the caller must additionally be a **human** acting for themselves
/// (ADR-0025 §7) — a machine reporter, a machine admin and a delegated
/// agent are all refused, so a member decides only in person.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/decide",
    operation_id = "decide_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = DecideRequest,
    responses(
        (status = 200, description = "The decision was recorded", body = WorkItem),
        (status = 400, description = "A missing target_repo, a missing review comment on a pr_review rejection, an archived project or an unregistered repository key on a Job-starting path (422 semantics)", body = ErrorDto),
        (status = 403, description = "Denied by the guard, or the caller is not a human", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The item is not decidable in its current status, or a conflicting decision stands", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.decide",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn decide_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<DecideRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    // the human-only rule (ADR-0025 §7) lives in the ops layer, shared with
    // the NATS face and audited there; the handler threads the verified
    // principal's kind and delegation state through
    let item = state
        .ops
        .decide_item(
            id,
            &request,
            caller.id,
            caller.kind,
            caller.on_behalf_of.is_some(),
        )
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// A manual status transition. The guard admits the reporter (owner), the
/// filing project's members and the org-admin (ADR-0029 §4, R0); the ops
/// layer then narrows: a caller who is neither the reporter nor a
/// guard-verified org-admin reached the route through the members arm and
/// may transition ONLY to `cancelled` — every other target is denied and
/// audited. The reporter and the org-admin keep the full manual machine.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/transition",
    operation_id = "transition_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = TransitionRequest,
    responses(
        (status = 200, description = "The transition was recorded", body = WorkItem),
        (status = 403, description = "Denied by the guard, or a member attempted a non-cancel transition (audited)", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The transition is not allowed, or the item changed concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.transition",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn transition_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<TransitionRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    // the members-arm narrowing (cancel only) reads the guard-verified
    // roles, in the ops layer — audited denial, identical on both faces
    let item = state
        .ops
        .transition_item(id, &request, caller.id, caller.roles.contains("org-admin"))
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// Creates a project (ADR-0029 §4/§8). The guard's Cedar contract is
/// signed-in (a to-be-created resource has no resolvable id, so no
/// attribute arm could fire); the human-only rule — agents never
/// self-organize — is the ops-layer predicate beside it, with audited
/// denials, shared with the NATS face. The id is caller-supplied or v7;
/// a create with an id that already exists replays the standing row.
#[utoipa::path(
    post,
    path = "/v0/projects",
    operation_id = "create_project",
    tag = "projects",
    request_body = CreateProjectRequest,
    responses(
        (status = 200, description = "The project already stood — the create replays it", body = Project),
        (status = 201, description = "The project was created", body = Project),
        (status = 403, description = "Denied by the guard, or the caller is not a human", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.create",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "literal", "id": "new"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn create_project(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<CreateProjectRequest>,
) -> Result<Response, ApiError> {
    // the human-only rule (ADR-0029 §4) lives in the ops layer, shared
    // with the NATS face and audited there; the handler threads the
    // verified principal's kind and delegation state through
    let (project, created) = state
        .ops
        .create_project(
            &request,
            caller.id,
            caller.kind,
            caller.on_behalf_of.is_some(),
        )
        .await
        .map_err(ApiError::from)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(project)).into_response())
}

/// Lists the projects the caller may see (ADR-0029 §4/§8): the guard's
/// contract is signed-in; the rows are SQL-scoped to the caller's own and
/// member projects, the org-admin caller unfiltered — a row filter, never
/// a denial.
#[utoipa::path(
    get,
    path = "/v0/projects",
    operation_id = "list_projects",
    tag = "projects",
    responses(
        (status = 200, description = "The caller's visible projects, oldest first", body = [Project]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.list",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn list_projects(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
) -> Result<Json<Vec<Project>>, ApiError> {
    // the org-admin narrowing reads the guard-verified roles — the
    // iam-server admin-vs-caller pattern; the SQL scopes the rows
    let projects = state
        .ops
        .list_projects(caller.id, caller.roles.contains("org-admin"))
        .await
        .map_err(ApiError::from)?;
    Ok(Json(projects))
}

/// Reads one project with its members and repository references.
#[utoipa::path(
    get,
    path = "/v0/projects/{id}",
    operation_id = "read_project",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    responses(
        (status = 200, description = "The project detail", body = ProjectDetail),
        (status = 403, description = "Denied by the guard (an unknown project denies too — fail closed)", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.get",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn read_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let (project, members, repositories) =
        state.ops.get_project(id).await.map_err(ApiError::from)?;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// Lists the items filed under a project (ADR-0029 §8), oldest first.
#[utoipa::path(
    get,
    path = "/v0/projects/{id}/items",
    operation_id = "list_project_items",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    responses(
        (status = 200, description = "The project's items, oldest first", body = [WorkItem]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.items",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn list_project_items(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<WorkItem>>, ApiError> {
    let items = state.ops.project_items(id).await.map_err(ApiError::from)?;
    Ok(Json(items))
}

/// Edits a project's metadata (ADR-0029 §8): first-writer-wins on the
/// `updated_at` version the caller saw — a lost race with the same content
/// replays, with different content conflicts. The optional owner transfer
/// is org-admin only; the owner (or a member — denied, members do not
/// manage) cannot hand the project over.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/edit",
    operation_id = "edit_project",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    request_body = EditProjectRequest,
    responses(
        (status = 200, description = "The project was edited (or the same edit already stood — a replay)", body = ProjectDetail),
        (status = 403, description = "Denied by the guard, or a non-admin owner transfer", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
        (status = 409, description = "The project changed concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.edit",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn edit_project(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<EditProjectRequest>,
) -> Result<Json<ProjectDetail>, ApiError> {
    // the org-admin-only owner transfer narrows on the guard-verified
    // roles, in the ops layer — audited denial, identical on both faces
    let (project, members, repositories) = state
        .ops
        .edit_project(id, &request, caller.id, caller.roles.contains("org-admin"))
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// Archives a project (ADR-0029 §8): atomic first-writer-wins on the
/// current status — a re-run of the settled archive replays. Archived
/// projects refuse item-level creates, assignment and decide-starts
/// (M4); the project faces themselves stay open.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/archive",
    operation_id = "archive_project",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    responses(
        (status = 200, description = "The project was archived (or already stood archived — a replay)", body = ProjectDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
        (status = 409, description = "The project changed concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.archive",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn archive_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let (project, members, repositories) = state
        .ops
        .archive_project(id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// Restores an archived project (ADR-0029 §8) — archive is reversible.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/restore",
    operation_id = "restore_project",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    responses(
        (status = 200, description = "The project was restored (or already stood active — a replay)", body = ProjectDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
        (status = 409, description = "The project changed concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.restore",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn restore_project(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let (project, members, repositories) = state
        .ops
        .restore_project(id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// Adds a project member (ADR-0029 §8): idempotent by the composite
/// primary key — the first writer's row wins, a replayed add answers the
/// standing detail unchanged.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/members",
    operation_id = "add_project_member",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    request_body = AddProjectMemberRequest,
    responses(
        (status = 200, description = "The membership already stood — the add replays", body = ProjectDetail),
        (status = 201, description = "The member was added", body = ProjectDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.members_add",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn add_project_member(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<AddProjectMemberRequest>,
) -> Result<Response, ApiError> {
    let ((project, members, repositories), created) = state
        .ops
        .add_project_member(id, &request, caller.id)
        .await
        .map_err(ApiError::from)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(ProjectDetail {
            project,
            members,
            repositories,
        }),
    )
        .into_response())
}

/// Removes a project member (ADR-0029 §8): absent-tolerant — a re-run
/// replays the standing detail.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/members/remove",
    operation_id = "remove_project_member",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    request_body = RemoveProjectMemberRequest,
    responses(
        (status = 200, description = "The member was removed (or already stood removed — a replay)", body = ProjectDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.members_remove",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn remove_project_member(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(request): Json<RemoveProjectMemberRequest>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let (project, members, repositories) = state
        .ops
        .remove_project_member(id, &request)
        .await
        .map_err(ApiError::from)?
        .0;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// Registers a project's repository reference (ADR-0029 §3/§8): the key
/// is shape-validated (the connector's own slug rule), never validated
/// against the connector — drift fails closed at effect time.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/repositories",
    operation_id = "add_project_repository",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    request_body = AddProjectRepositoryRequest,
    responses(
        (status = 200, description = "The reference already stood — the registration replays", body = ProjectDetail),
        (status = 201, description = "The repository reference was registered", body = ProjectDetail),
        (status = 400, description = "The catalog key is not a valid slug", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.repositories_add",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn add_project_repository(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<AddProjectRepositoryRequest>,
) -> Result<Response, ApiError> {
    let ((project, members, repositories), created) = state
        .ops
        .add_project_repository(id, &request, caller.id)
        .await
        .map_err(ApiError::from)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(ProjectDetail {
            project,
            members,
            repositories,
        }),
    )
        .into_response())
}

/// Removes a project's repository reference (ADR-0029 §8):
/// absent-tolerant — a re-run replays the standing detail.
#[utoipa::path(
    post,
    path = "/v0/projects/{id}/repositories/remove",
    operation_id = "remove_project_repository",
    tag = "projects",
    params(("id" = Uuid, Path, description = "The project id")),
    request_body = RemoveProjectRepositoryRequest,
    responses(
        (status = 200, description = "The reference was removed (or already stood removed — a replay)", body = ProjectDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such project", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.projects.repositories_remove",
            "access": "signed_in",
            "resource": {"kind": "Project", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn remove_project_repository(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(request): Json<RemoveProjectRepositoryRequest>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let (project, members, repositories) = state
        .ops
        .remove_project_repository(id, &request)
        .await
        .map_err(ApiError::from)?
        .0;
    Ok(Json(ProjectDetail {
        project,
        members,
        repositories,
    }))
}

/// The guarded `/v0` workitems API: every route when `read_only` is `false`,
/// or only the read routes when `read_only` is `true` (passive
/// data-protection mode). Public health and OpenAPI routes belong to the
/// hosting `aioverload-app`.
pub fn router(state: Arc<AppState>, guard: Arc<GuardState>, read_only: bool) -> Router {
    let reads = Router::new()
        .route("/v0/items/{id}", get(read_item))
        .route("/v0/projects", get(list_projects))
        .route("/v0/projects/{id}", get(read_project))
        .route("/v0/projects/{id}/items", get(list_project_items));
    let routes = if read_only {
        reads
    } else {
        reads
            .route("/v0/items", post(create_item))
            .route("/v0/items/{id}/edit", post(edit_item))
            .route("/v0/items/{id}/reparent", post(reparent_item))
            .route("/v0/items/{id}/assign", post(assign_item))
            .route("/v0/items/{id}/decide", post(decide_item))
            .route("/v0/items/{id}/transition", post(transition_item))
            .route("/v0/projects", post(create_project))
            .route("/v0/projects/{id}/edit", post(edit_project))
            .route("/v0/projects/{id}/archive", post(archive_project))
            .route("/v0/projects/{id}/restore", post(restore_project))
            .route("/v0/projects/{id}/members", post(add_project_member))
            .route(
                "/v0/projects/{id}/members/remove",
                post(remove_project_member),
            )
            .route(
                "/v0/projects/{id}/repositories",
                post(add_project_repository),
            )
            .route(
                "/v0/projects/{id}/repositories/remove",
                post(remove_project_repository),
            )
    };
    let app = routes
        .layer(axum::middleware::from_fn_with_state(
            guard,
            guard_middleware,
        ))
        .with_state(state);
    // outside the guard: the span and the request id cover denials too
    aioverload_shared::http::instrument_requests(app)
}
