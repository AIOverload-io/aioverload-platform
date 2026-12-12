//! The environment API: seven routes, every one declaring its action/resource
//! contract, all behind the guard.
//!
//! # The routes (v0, unstable)
//!
//! | Method   | Path                   | Operation        | Action                    |
//! |----------|------------------------|------------------|---------------------------|
//! | `POST`   | `/v0/envs`             | `create_env`     | `sandbox.envs.create`     |
//! | `GET`    | `/v0/envs`             | `list_envs`      | `sandbox.envs.list`       |
//! | `GET`    | `/v0/envs/{id}`        | `read_env`       | `sandbox.envs.read`        |
//! | `POST`   | `/v0/envs/{id}/exec`   | `exec_env`       | `sandbox.envs.exec`        |
//! | `POST`   | `/v0/envs/{id}/files`  | `copy_files`     | `sandbox.envs.files`       |
//! | `DELETE` | `/v0/envs/{id}`        | `destroy_env`    | `sandbox.envs.destroy`     |
//! | `GET`    | `/v0/toolsets`         | `list_toolsets`  | `sandbox.toolsets.list`    |
//!
//! # The action/resource contract
//!
//! Every route carries its route contract
//! ([`aioverload_iam::guard::RouteContract`]) as the `x-aioverload-contract`
//! extension of its OpenAPI annotation (see [`crate::openapi`]) — the same
//! wire format the IAM policy generator and guard consume. A route without a
//! contract is a build-time mistake: [`crate::openapi::contracts`] fails, the
//! daemon refuses to start, and the runtime guard denies the request.
//!
//! # The guard
//!
//! Every request passes [`crate::guard::guard_middleware`] — the
//! consumer-side wiring of the real iam guard, assembled from this
//! service's own contracts ([`crate::openapi::contracts`], parsed into
//! iam's types) and the committed Cedar baseline. Deny by default, audit
//! everything, fail closed: see [`crate::guard`] for how a service that
//! is not the iam server mounts the platform guard, and what that means
//! for tokens, fresh roles and the audit trail.

use std::sync::Arc;

use aioverload_iam::authorizer::Authenticated;
use axum::Json;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;

use axum::Router;
use axum::extract::Query;
use axum::routing::get;
use axum::routing::post;
use serde::Deserialize;
use serde::Serialize;
use utoipa::ToSchema;

use uuid::Uuid;

use crate::events::EnvEvents;
use crate::manifest::Manifest;
use crate::ops;
use crate::orchestrator::EnvRecord;
use crate::orchestrator::EnvSummary;
use crate::orchestrator::Orchestrator;
use crate::port::{ExecEventStream, LocalSandbox, SandboxCommandPort};
use crate::runtime::RuntimeBackend;
use crate::store::Store;
use crate::toolsets::ToolsetEntry;

/// The shared API error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response: unauthenticated and unauthorized
/// worker refusals stay `401` and `403`, unknown environments are `404`,
/// idempotence conflicts and in-flight duplicates are `409`, a split
/// `app-api` missing its private worker endpoint is `503`, everything else
/// `500` with the message.
#[derive(Debug)]
pub enum ApiError {
    /// The caller is not authenticated.
    Unauthorized(String),
    /// The caller is authenticated but not allowed.
    Forbidden(String),
    /// No environment with this id exists.
    NotFound(String),
    /// The id exists with different content, or another instance is
    /// executing it right now.
    Conflict(String),
    /// A required worker endpoint is unavailable (refused before any side
    /// effect).
    Unavailable(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Unauthorized(message) => {
                (StatusCode::UNAUTHORIZED, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Forbidden(message) => {
                (StatusCode::FORBIDDEN, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::NotFound(message) => {
                (StatusCode::NOT_FOUND, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Conflict(message) => {
                (StatusCode::CONFLICT, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Unavailable(message) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorDto { error: message }),
            )
                .into_response(),
            ApiError::Internal(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorDto { error: message }),
            )
                .into_response(),
        }
    }
}

impl From<ops::OpsError> for ApiError {
    fn from(error: ops::OpsError) -> Self {
        match error {
            ops::OpsError::NotFound(message) => ApiError::NotFound(message),
            ops::OpsError::Conflict(message) | ops::OpsError::InProgress(message) => {
                ApiError::Conflict(message)
            }
            ops::OpsError::Failed(message) => ApiError::Internal(message),
        }
    }
}

/// Maps one orchestrator error to an API error.
///
/// Unknown environments (the orchestrator's clear prefix) become `404`s;
/// everything else is an internal error carrying the message.
pub fn map_error(error: Box<dyn std::error::Error + Send + Sync>) -> ApiError {
    let message = error.to_string();
    if message.contains("no such environment") {
        ApiError::NotFound(message)
    } else {
        ApiError::Internal(message)
    }
}

/// The state every route handler works with: the static toolset catalog
/// plus the caller-context command port (local in-process on a co-located
/// `api`+`worker` or standalone sandbox, worker-forwarding on a split
/// `app-api`).
pub struct AppState {
    /// The static toolset catalog (no engine dial required).
    pub toolsets: Vec<ToolsetEntry>,
    /// The sandbox command port executing the verified operations.
    pub commands: Arc<dyn SandboxCommandPort>,
}

impl AppState {
    /// Assembles the state over the local Docker orchestrator.
    #[must_use]
    pub fn new(orchestrator: Orchestrator, events: EnvEvents, store: Store) -> Self {
        Self::with_runtime(Arc::new(orchestrator.clone()), orchestrator, events, store)
    }

    /// Assembles the state with an explicit local runtime backend.
    #[must_use]
    pub fn with_runtime(
        runtime: Arc<dyn RuntimeBackend>,
        orchestrator: Orchestrator,
        events: EnvEvents,
        store: Store,
    ) -> Self {
        let toolsets = runtime.toolsets();
        AppState {
            toolsets,
            commands: Arc::new(LocalSandbox {
                runtime,
                orchestrator,
                events,
                store,
            }),
        }
    }

    /// Assembles the state over an explicit command port (e.g. the split
    /// `app-api` worker-forwarding port).
    #[must_use]
    pub fn with_commands(
        toolsets: Vec<ToolsetEntry>,
        commands: Arc<dyn SandboxCommandPort>,
    ) -> Self {
        AppState { toolsets, commands }
    }
}

/// Extracts the verified caller's bearer token from the `Authorization`
/// header for the command port (proof minting or the worker HTTP exception;
/// never persisted).
fn bearer_of(headers: &axum::http::HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::Internal("the request carries no Authorization header".into()))?;
    let token = value.strip_prefix("Bearer ").ok_or_else(|| {
        ApiError::Internal("the Authorization header carries no bearer token".into())
    })?;
    Ok(token.trim().to_string())
}

/// The guarded `/v0` environment API: all seven routes when `read_only` is
/// `false`, or only the read routes when `read_only` is `true` (passive
/// data-protection mode). Public health and OpenAPI routes belong to the
/// hosting `aioverload-app`.
pub fn router(
    state: Arc<AppState>,
    guard: Arc<crate::guard::GuardState>,
    read_only: bool,
) -> Router {
    router_with_extra(state, guard, read_only, Router::new())
}

/// [`router`] with extra routes grafted in *before* the guard layer — the
/// test seam proving that an undeclared route is denied no matter where it
/// was mounted. Handlers of the extra router take the same state.
pub fn router_with_extra(
    state: Arc<AppState>,
    guard: Arc<crate::guard::GuardState>,
    read_only: bool,
    extra: Router<Arc<AppState>>,
) -> Router {
    let routes = if read_only {
        Router::new()
            .route("/v0/envs", get(list_envs))
            .route("/v0/envs/{id}", get(read_env))
            .route("/v0/toolsets", get(list_toolsets))
    } else {
        Router::new()
            .route("/v0/envs", post(create_env).get(list_envs))
            .route("/v0/envs/{id}", get(read_env).delete(destroy_env))
            .route("/v0/envs/{id}/exec", post(exec_env))
            .route("/v0/envs/{id}/files", post(copy_files))
            .route("/v0/toolsets", get(list_toolsets))
    };
    let app = routes
        .merge(extra)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::guard::guard_middleware,
        ));
    // outside the guard: the span and the request id cover denials too
    aioverload_shared::http::instrument_requests(app)
}

/// The parsed `:id` path parameter: a `404` on malformed ids.
fn env_id(raw: String) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&raw)
        .map_err(|e| ApiError::NotFound(format!("no such environment: {raw} ({e})")))
}

/// The create query: the caller's idempotency id (ADR-0016 — creation ids
/// are caller-generated so get-or-create can bind them durably).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CreateEnvParams {
    /// The caller-chosen environment id; absent, the daemon generates one
    /// and the call is a plain creation.
    #[serde(default)]
    pub env_id: Option<Uuid>,
}

/// Creates an environment from a manifest.
///
/// With `?env_id=`, the creation is get-or-create: the same id with the
/// same manifest and owner replays the stored record (`200`), different
/// content is a `409`, and a redelivery while the creation is in flight
/// elsewhere is a `409` too — retry it.
#[utoipa::path(
    post,
    path = "/v0/envs",
    operation_id = "create_env",
    tag = "envs",
    params(CreateEnvParams),
    request_body = Manifest,
    responses(
        (status = 201, description = "The environment was created and is ready", body = EnvRecord),
        (status = 200, description = "Get-or-create replay: the environment already existed, its stored record returns verbatim", body = EnvRecord),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The id exists with a different manifest or owner, or its creation is in flight on another instance", body = ErrorDto),
        (status = 500, description = "Creation failed; the partial environment was destroyed", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.create",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "literal", "id": "new"}},
            // plan.json: "principals with sandbox.envs.create" — the
            // closest iam's vocabulary gets is empty conditions: any
            // authenticated principal may create (owning what it creates).
            // self_resource must stay false: the create resource id is the
            // literal "new", so a self condition would render as
            // `resource.id == principal.id` and never match.
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn create_env(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    headers: axum::http::HeaderMap,
    Query(params): Query<CreateEnvParams>,
    Json(manifest): Json<Manifest>,
) -> Result<(StatusCode, Json<EnvRecord>), ApiError> {
    // The environment's platform owner is its creator — the principal
    // the guard verified (for a delegated agent, the substituted
    // delegator: an environment an agent creates belongs to the
    // principal it acts for). Recorded on every resource's labels,
    // named by the attribute resolver at decision time.
    let caller_token = bearer_of(&headers)?;
    let outcome = state
        .commands
        .create_env(&caller_token, caller.id, &manifest, params.env_id)
        .await?;
    let status = if outcome.was_executed() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(outcome.into_inner())))
}

/// Lists running environments with owners and status.
#[utoipa::path(
    get,
    path = "/v0/envs",
    operation_id = "list_envs",
    tag = "envs",
    responses(
        (status = 200, description = "Every environment, from the engine's labels", body = [EnvSummary]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.list",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
async fn list_envs(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<EnvSummary>>, ApiError> {
    let caller_token = bearer_of(&headers)?;
    let envs = state.commands.list_envs(&caller_token).await?;
    Ok(Json(envs))
}

/// Reads one environment: containers, services, connection info.
#[utoipa::path(
    get,
    path = "/v0/envs/{id}",
    operation_id = "read_env",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    responses(
        (status = 200, description = "The environment", body = EnvRecord),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.read",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn read_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<EnvRecord>, ApiError> {
    let id = env_id(id)?;
    let caller_token = bearer_of(&headers)?;
    let record = state.commands.read_env(&caller_token, id).await?;
    Ok(Json(record))
}

/// Destroys an environment: network, containers and volumes.
///
/// With `?command_id=`, the destroy is idempotent: a redelivery replays
/// the recorded success (`204`); without one it is the plain destroy. A
/// `404` always means already gone.
#[utoipa::path(
    delete,
    path = "/v0/envs/{id}",
    operation_id = "destroy_env",
    tag = "envs",
    params(
        ("id" = Uuid, Path, description = "The environment id"),
        DestroyEnvParams,
    ),
    responses(
        (status = 204, description = "The environment is destroyed; nothing is left behind (replayed verbatim on redelivery)",),
        (status = 404, description = "No environment with this id — already gone", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the destroy is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.destroy",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn destroy_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    Query(params): Query<DestroyEnvParams>,
) -> Result<StatusCode, ApiError> {
    let id = env_id(id)?;
    let caller_token = bearer_of(&headers)?;
    state
        .commands
        .destroy_env(&caller_token, id, params.command_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The destroy query: the caller's idempotency id.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DestroyEnvParams {
    /// The caller's command id; absent, the destroy is not journaled.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The exec request: the command, where it runs, and the caller's
/// idempotency id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    /// The command and its arguments, e.g. `["uv", "--version"]`.
    pub cmd: Vec<String>,
    /// Working directory inside the container; defaults to the workspace.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// The caller's command id: with it, the exec runs exactly once — a
    /// redelivery replays the stored output instead of re-executing.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// Executes a command in the environment's primary container and streams
/// its output back as NDJSON (one [`ExecEvent`] per line, ending with the
/// `exit` event).
#[utoipa::path(
    post,
    path = "/v0/envs/{id}/exec",
    operation_id = "exec_env",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    request_body = ExecRequest,
    responses(
        (status = 200, description = "The output stream: one ExecEvent JSON object per line — on a redelivered command_id, the stored output verbatim", content_type = "application/x-ndjson"),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the command is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.exec",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn exec_env(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ExecRequest>,
) -> Result<Response, ApiError> {
    let id = env_id(id)?;
    let caller_token = bearer_of(&headers)?;
    let stream = state.commands.exec_env(&caller_token, id, request).await?;
    Ok(ndjson_response(stream))
}

/// The NDJSON streaming response of an exec: one [`ExecEvent`] per line.
fn ndjson_response(events: ExecEventStream) -> Response {
    use futures::StreamExt;
    let stream = events.map(|event| {
        let mut line = serde_json::to_vec(&event).unwrap_or_default();
        line.push(b'\n');
        Ok::<Vec<u8>, std::io::Error>(line)
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// The direction of a file copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CopyDirection {
    /// Into the environment workspace.
    In,
    /// Out of the environment workspace.
    Out,
}

/// One file, base64-encoded for the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FilePayload {
    /// Path relative to the workspace root.
    pub path: String,
    /// The file contents, base64-encoded.
    pub content_base64: String,
}

/// The file-copy request: direction plus the files (in) or paths (out),
/// and the caller's idempotency id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyFilesRequest {
    /// Which way the files travel.
    pub direction: CopyDirection,
    /// For `in`: the files to copy into the workspace.
    #[serde(default)]
    pub files: Vec<FilePayload>,
    /// For `out`: the workspace-relative paths to read back.
    #[serde(default)]
    pub paths: Vec<String>,
    /// The caller's command id: with it, the copy runs exactly once — a
    /// redelivery replays the stored result instead of re-copying.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The file-copy response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyFilesResponse {
    /// For `in`: how many files landed in the workspace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copied: Option<usize>,
    /// For `out`: the files read back from the workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FilePayload>,
}

/// Copies files in or out of the environment workspace.
#[utoipa::path(
    post,
    path = "/v0/envs/{id}/files",
    operation_id = "copy_files",
    tag = "envs",
    params(("id" = Uuid, Path, description = "The environment id")),
    request_body = CopyFilesRequest,
    responses(
        (status = 200, description = "The copy result — on a redelivered command_id, the stored result verbatim", body = CopyFilesResponse),
        (status = 404, description = "No environment with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the copy is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.envs.files",
            "access": "signed_in",
            "resource": {"kind": "SandboxEnv", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn copy_files(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CopyFilesRequest>,
) -> Result<Json<CopyFilesResponse>, ApiError> {
    let id = env_id(id)?;
    let caller_token = bearer_of(&headers)?;
    let response = state
        .commands
        .copy_files(&caller_token, id, request)
        .await?;
    Ok(Json(response))
}

/// Lists built-in and configured toolsets with their pinned versions.
#[utoipa::path(
    get,
    path = "/v0/toolsets",
    operation_id = "list_toolsets",
    tag = "toolsets",
    responses(
        (status = 200, description = "The toolset catalog", body = [ToolsetEntry]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "sandbox.toolsets.list",
            "access": "signed_in",
            "resource": {"kind": "SandboxToolset", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn list_toolsets(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ToolsetEntry>>, ApiError> {
    Ok(Json(state.toolsets.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    #[test]
    fn api_errors_map_not_found_by_message() {
        let not_found = map_error("no such environment: 0000".into());
        assert!(matches!(not_found, ApiError::NotFound(_)));
        let internal = map_error("failed to create the network".into());
        assert!(matches!(internal, ApiError::Internal(_)));
    }

    #[test]
    fn file_payloads_base64_roundtrip_through_the_wire() {
        let payload = FilePayload {
            path: "a.txt".into(),
            content_base64: BASE64.encode(b"hello"),
        };
        let json = serde_json::to_string(&payload).unwrap();
        let parsed: FilePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(BASE64.decode(parsed.content_base64).unwrap(), b"hello");
    }
}
