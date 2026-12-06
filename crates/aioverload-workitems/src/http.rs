//! The HTTP face of the workitems service (ADR-0013, ADR-0025 §9): item
//! create/get/edit/reparent/assign/decide/transition, every route guarded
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
    Activity, AssignItemRequest, CreateItemRequest, DecideRequest, EditItemRequest,
    ImplementationAttempt, Proposal, ReparentRequest, TransitionRequest, WorkItem,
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

/// Creates a work item.
#[utoipa::path(
    post,
    path = "/v0/items",
    operation_id = "create_item",
    tag = "items",
    request_body = CreateItemRequest,
    responses(
        (status = 201, description = "The item was created", body = WorkItem),
        (status = 400, description = "A hierarchy invariant is violated", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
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
    let item = state
        .ops
        .create_item(&request, caller.id)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(item)))
}

/// Reads one item with its proposals and activity.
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
            "who": {"roles": [], "self_resource": false, "owner": true}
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

/// Edits an item's mutable fields.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/edit",
    operation_id = "edit_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = EditItemRequest,
    responses(
        (status = 200, description = "The item was edited", body = WorkItem),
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
async fn edit_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<EditItemRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    let item = state
        .ops
        .edit_item(id, &request, caller.id)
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

/// Assigns an item to an agent.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/assign",
    operation_id = "assign_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = AssignItemRequest,
    responses(
        (status = 200, description = "The item was assigned and the refinement started", body = WorkItem),
        (status = 403, description = "Denied by the guard or the delegation validation", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The item is not ready, or was assigned concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.assign",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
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
/// starts a new implementation attempt. The caller must be a **human** AND
/// the reporter owner or org-admin (ADR-0025 §7) — a machine reporter, a
/// machine admin and the assigned agent are all refused.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/decide",
    operation_id = "decide_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = DecideRequest,
    responses(
        (status = 200, description = "The decision was recorded", body = WorkItem),
        (status = 400, description = "A missing target_repo, or a missing review comment on a pr_review rejection", body = ErrorDto),
        (status = 403, description = "Denied by the guard, or the caller is not a human", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The item is not decidable in its current status, or a conflicting decision stands", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.decide",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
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

/// A manual status transition.
#[utoipa::path(
    post,
    path = "/v0/items/{id}/transition",
    operation_id = "transition_item",
    tag = "items",
    params(("id" = Uuid, Path, description = "The item id")),
    request_body = TransitionRequest,
    responses(
        (status = 200, description = "The transition was recorded", body = WorkItem),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such item", body = ErrorDto),
        (status = 409, description = "The transition is not allowed, or the item changed concurrently", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workitems.items.transition",
            "access": "signed_in",
            "resource": {"kind": "WorkItem", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn transition_item(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<TransitionRequest>,
) -> Result<Json<WorkItem>, ApiError> {
    let item = state
        .ops
        .transition_item(id, &request, caller.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(item))
}

/// The service router: the guarded `/v0` routes plus the public
/// infrastructure routes.
pub fn router(state: Arc<AppState>, guard: Arc<GuardState>) -> Router {
    Router::new()
        .route("/v0/items", post(create_item))
        .route("/v0/items/{id}", get(read_item))
        .route("/v0/items/{id}/edit", post(edit_item))
        .route("/v0/items/{id}/reparent", post(reparent_item))
        .route("/v0/items/{id}/assign", post(assign_item))
        .route("/v0/items/{id}/decide", post(decide_item))
        .route("/v0/items/{id}/transition", post(transition_item))
        .route("/openapi.json", get(crate::openapi::serve))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            guard,
            guard_middleware,
        ))
        .with_state(state)
}
