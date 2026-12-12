//! The HTTP face of the workflows service (ADR-0013): definition publish,
//! execution start/signal/cancel/query and approval decision, every route
//! guarded deny-by-default with its action/resource contract committed in
//! the OpenAPI document. The handlers are thin adapters over
//! [`crate::ops::Ops`], the operation layer both faces share.
//!
//! | Method | Path | Operation | Action |
//! |--------|------|-----------|--------|
//! | `POST` | `/v0/definitions` | `publish_definition` | `workflows.definitions.publish` |
//! | `GET`  | `/v0/definitions` | `list_definitions` | `workflows.definitions.list` |
//! | `GET`  | `/v0/definitions/{name}/{version}` | `read_definition` | `workflows.definitions.read` |
//! | `POST` | `/v0/executions` | `start_execution` | `workflows.executions.start` |
//! | `GET`  | `/v0/executions` | `list_executions` | `workflows.executions.list` |
//! | `GET`  | `/v0/executions/{id}` | `read_execution` | `workflows.executions.get` |
//! | `GET`  | `/v0/executions/{id}/steps` | `read_execution_steps` | `workflows.executions.get` |
//! | `POST` | `/v0/executions/{id}/signals` | `signal_execution` | `workflows.executions.signal` |
//! | `POST` | `/v0/executions/{id}/cancel` | `cancel_execution` | `workflows.executions.cancel` |
//! | `POST` | `/v0/executions/{id}/approvals/decide` | `decide_approval` | `workflows.approvals.decide` |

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

use crate::commands::WorkflowCommandPort;
use crate::contracts::{
    ApprovalDecision, DecideApprovalRequest, DefinitionRecord, ExecutionDetail, ExecutionView,
    PublishDefinitionRequest, PublishedDefinition, SignalRequest, StartExecutionRequest,
    StartedExecution,
};
use crate::guard::{GuardState, guard_middleware};
use crate::ops::{OpError, Ops};
use crate::store::Store;

/// The shared handler state.
pub struct AppState {
    /// The operation layer (local execution reads).
    pub ops: Arc<Ops>,
    /// The own-state store (the definition reads).
    pub store: Store,
    /// The single workflow command port for worker-requiring mutations
    /// (start/signal/cancel/decide): the local `Ops` on a worker/standalone
    /// process, or `JetStreamWorkflowCommands` on a split `app-api`.
    /// Definition publish is a synchronous local store write through `ops`.
    pub commands: Arc<dyn WorkflowCommandPort>,
}

impl AppState {
    /// Assembles the state over the operation layer, store and command port.
    #[must_use]
    pub fn new(ops: Arc<Ops>, store: Store, commands: Arc<dyn WorkflowCommandPort>) -> Self {
        Self {
            ops,
            store,
            commands,
        }
    }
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
    /// The id exists with different content, or the decision conflicts.
    Conflict(String),
    /// The request is malformed.
    BadRequest(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl From<OpError> for ApiError {
    fn from(error: OpError) -> Self {
        match error {
            OpError::NotFound(message) => ApiError::NotFound(message),
            OpError::Conflict(message) => ApiError::Conflict(message),
            OpError::BadRequest(message) => ApiError::BadRequest(message),
            OpError::Transient(message) | OpError::Internal(message) => ApiError::Internal(message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message),
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        };
        (status, Json(ErrorDto { error: message })).into_response()
    }
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(error.to_string())
}

/// Extracts the verified request's bearer token so a split `app-api` can
/// mint the caller-bound IAM command proof in memory (never persisted).
fn bearer_of(headers: &axum::http::HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::BadRequest("the request carries no Authorization header".into())
        })?;
    value
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::BadRequest("the Authorization header is not a bearer token".into())
        })
}

/// Publishes a new immutable definition version.
#[utoipa::path(
    post,
    path = "/v0/definitions",
    operation_id = "publish_definition",
    tag = "definitions",
    request_body = PublishDefinitionRequest,
    responses(
        (status = 201, description = "The definition version was published", body = PublishedDefinition),
        (status = 400, description = "The definition is invalid", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The version is already published; a definition change is a new version", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.definitions.publish",
            "access": "signed_in",
            "resource": {"kind": "WorkflowDefinition", "selector": {"from": "literal", "id": "registry"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn publish_definition(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<PublishDefinitionRequest>,
) -> Result<(StatusCode, Json<PublishedDefinition>), ApiError> {
    let published = state
        .ops
        .publish_definition(&request.definition, caller.id)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(published)))
}

/// Lists every published definition version.
#[utoipa::path(
    get,
    path = "/v0/definitions",
    operation_id = "list_definitions",
    tag = "definitions",
    responses(
        (status = 200, description = "Every published definition version", body = [DefinitionRecord]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.definitions.list",
            "access": "signed_in",
            "resource": {"kind": "WorkflowDefinition", "selector": {"from": "literal", "id": "registry"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn list_definitions(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DefinitionRecord>>, ApiError> {
    let records = state.store.list_definitions().await.map_err(internal)?;
    Ok(Json(records))
}

/// Reads one published definition version.
#[utoipa::path(
    get,
    path = "/v0/definitions/{name}/{version}",
    operation_id = "read_definition",
    tag = "definitions",
    params(
        ("name" = String, Path, description = "The definition name"),
        ("version" = u32, Path, description = "The published version"),
    ),
    responses(
        (status = 200, description = "The published definition", body = DefinitionRecord),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such definition version", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.definitions.read",
            "access": "signed_in",
            "resource": {"kind": "WorkflowDefinition", "selector": {"from": "literal", "id": "registry"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn read_definition(
    State(state): State<Arc<AppState>>,
    Path((name, version)): Path<(String, u32)>,
) -> Result<Json<DefinitionRecord>, ApiError> {
    let records = state.store.list_definitions().await.map_err(internal)?;
    let record = records
        .into_iter()
        .find(|record| record.name == name && record.version == version)
        .ok_or_else(|| ApiError::NotFound(format!("no definition `{name}` version {version}")))?;
    Ok(Json(record))
}

/// Starts an execution of a published definition.
#[utoipa::path(
    post,
    path = "/v0/executions",
    operation_id = "start_execution",
    tag = "executions",
    request_body = StartExecutionRequest,
    responses(
        (status = 201, description = "The execution was started", body = StartedExecution),
        (status = 200, description = "Idempotent replay: the execution id already existed with the same content", body = StartedExecution),
        (status = 400, description = "The request is invalid (unknown definition, bad input)", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The execution id exists with different content", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.start",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "literal", "id": "new"}},
            // any authenticated principal may start — owning what it starts
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn start_execution(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    headers: axum::http::HeaderMap,
    Json(request): Json<StartExecutionRequest>,
) -> Result<(StatusCode, Json<StartedExecution>), ApiError> {
    // anti-spoof: the initiator is the caller — an explicitly different
    // value is a deterministic 400 before any effect
    let mut request = request;
    if let Some(initiator) = request.initiator_id
        && initiator != caller.id
    {
        return Err(ApiError::BadRequest(
            "the initiator_id must be the caller's own id".to_string(),
        ));
    }
    request.initiator_id = Some(caller.id);
    let caller_token = bearer_of(&headers)?;
    let started = state
        .commands
        .start_execution(Some(&caller_token), caller.id, &request)
        .await
        .map_err(ApiError::from)?;
    let status = if started.replayed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(started)))
}

/// Lists executions (the projection, enriched with the public status).
#[utoipa::path(
    get,
    path = "/v0/executions",
    operation_id = "list_executions",
    tag = "executions",
    responses(
        (status = 200, description = "Every execution, newest first", body = [ExecutionView]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.list",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn list_executions(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ExecutionView>>, ApiError> {
    let views = state.ops.list_executions().await.map_err(ApiError::from)?;
    Ok(Json(views))
}

/// Reads one execution: the projection plus the public status (the
/// engine's authoritative state, mapped onto the public vocabulary) and,
/// when finished, the outcome.
#[utoipa::path(
    get,
    path = "/v0/executions/{id}",
    operation_id = "read_execution",
    tag = "executions",
    params(("id" = String, Path, description = "The execution id")),
    responses(
        (status = 200, description = "The execution view", body = ExecutionView),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such execution", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.get",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "path_param", "name": "id"}},
            // the owner, the initiator (the members arm) or an org-admin
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn read_execution(
    State(state): State<Arc<AppState>>,
    Path(execution_id): Path<String>,
) -> Result<Json<ExecutionView>, ApiError> {
    let view = state
        .ops
        .execution_view(&execution_id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(view))
}

/// Reads one execution's step journal and children, from the engine's
/// authoritative store.
#[utoipa::path(
    get,
    path = "/v0/executions/{id}/steps",
    operation_id = "read_execution_steps",
    tag = "executions",
    params(("id" = String, Path, description = "The execution id")),
    responses(
        (status = 200, description = "The execution detail", body = ExecutionDetail),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such execution", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.get",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "path_param", "name": "id"}},
            // the owner, the initiator (the members arm) or an org-admin
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn read_execution_steps(
    State(state): State<Arc<AppState>>,
    Path(execution_id): Path<String>,
) -> Result<Json<ExecutionDetail>, ApiError> {
    let detail = state
        .ops
        .execution_detail(&execution_id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(detail))
}

/// Signals an execution: an external event for a waiting `wait` event step.
#[utoipa::path(
    post,
    path = "/v0/executions/{id}/signals",
    operation_id = "signal_execution",
    tag = "executions",
    params(("id" = String, Path, description = "The execution id")),
    request_body = SignalRequest,
    responses(
        (status = 202, description = "The signal was delivered to the engine"),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such execution", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.signal",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn signal_execution(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    headers: axum::http::HeaderMap,
    Path(execution_id): Path<String>,
    Json(request): Json<SignalRequest>,
) -> Result<StatusCode, ApiError> {
    let caller_token = bearer_of(&headers)?;
    state
        .commands
        .signal_execution(Some(&caller_token), caller.id, &execution_id, &request)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::ACCEPTED)
}

/// Cancels an execution and its children.
#[utoipa::path(
    post,
    path = "/v0/executions/{id}/cancel",
    operation_id = "cancel_execution",
    tag = "executions",
    params(("id" = String, Path, description = "The execution id")),
    responses(
        (status = 202, description = "The cancellation was requested"),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 404, description = "No such execution", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.executions.cancel",
            "access": "signed_in",
            "resource": {"kind": "WorkflowExecution", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn cancel_execution(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    headers: axum::http::HeaderMap,
    Path(execution_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller_token = bearer_of(&headers)?;
    state
        .commands
        .cancel_execution(Some(&caller_token), caller.id, &execution_id)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::ACCEPTED)
}

/// Decides a pending approval. The guard has already established that the
/// caller is the assigned approver (fresh owner resolution); the operation
/// records the decision and delivers it to the waiting execution.
#[utoipa::path(
    post,
    path = "/v0/executions/{id}/approvals/decide",
    operation_id = "decide_approval",
    tag = "approvals",
    params(("id" = String, Path, description = "The execution id")),
    request_body = DecideApprovalRequest,
    responses(
        (status = 200, description = "The decision was recorded and delivered", body = ApprovalDecision),
        (status = 403, description = "Denied by the guard (not the assigned approver)", body = ErrorDto),
        (status = 404, description = "No such execution", body = ErrorDto),
        (status = 409, description = "No pending approval with this step id, or a conflicting decision stands", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "workflows.approvals.decide",
            "access": "signed_in",
            "resource": {"kind": "Approval", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": [], "self_resource": false, "owner": true}
        }))
    )
)]
async fn decide_approval(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    headers: axum::http::HeaderMap,
    Path(execution_id): Path<String>,
    Json(request): Json<DecideApprovalRequest>,
) -> Result<Json<ApprovalDecision>, ApiError> {
    let caller_token = bearer_of(&headers)?;
    let decision = state
        .commands
        .decide_approval(Some(&caller_token), caller.id, &execution_id, &request)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(decision))
}

/// The guarded `/v0` workflows API: every route when `read_only` is `false`,
/// or only the read routes when `read_only` is `true` (passive
/// data-protection mode). Public health and OpenAPI routes belong to the
/// hosting `aioverload-app`.
pub fn router(state: Arc<AppState>, guard: Arc<GuardState>, read_only: bool) -> Router {
    let reads = Router::new()
        .route("/v0/definitions", get(list_definitions))
        .route("/v0/definitions/{name}/{version}", get(read_definition))
        .route("/v0/executions", get(list_executions))
        .route("/v0/executions/{id}", get(read_execution))
        .route("/v0/executions/{id}/steps", get(read_execution_steps));
    let routes = if read_only {
        reads
    } else {
        reads
            .route("/v0/definitions", post(publish_definition))
            .route("/v0/executions", post(start_execution))
            .route("/v0/executions/{id}/signals", post(signal_execution))
            .route("/v0/executions/{id}/cancel", post(cancel_execution))
            .route(
                "/v0/executions/{id}/approvals/decide",
                post(decide_approval),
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
