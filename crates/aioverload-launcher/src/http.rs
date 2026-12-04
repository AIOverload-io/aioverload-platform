//! The launcher API: five routes, every one declaring its action/resource
//! contract, all behind the guard — `/v0` declared in-router and served with
//! `axum::serve` directly, mirroring the iam and sandbox daemons (the shared
//! bootstrap's `nest()` strips the version prefix from the middleware-visible
//! URI, which breaks the guard's contract lookup).
//!
//! # The routes (v0, unstable)
//!
//! | Method | Path                     | Operation       | Action                     |
//! |--------|--------------------------|-----------------|----------------------------|
//! | `POST` | `/v0/agents`             | `launch_agent`  | `launcher.agents.create`   |
//! | `GET`  | `/v0/agents/{id}`        | `read_run`     | `launcher.agents.read`     |
//! | `GET`  | `/v0/agents/{id}/output` | `stream_output` | `launcher.agents.output`  |
//! | `POST` | `/v0/agents/{id}/stop`   | `stop_run`      | `launcher.agents.stop`     |
//! | `GET`  | `/v0/harnesses`          | `list_harnesses`| `launcher.harnesses.list` |
//!
//! # The action/resource contract
//!
//! Every route carries its contract
//! ([`aioverload_iam::guard::RouteContract`]) as the `x-aioverload-contract`
//! extension of its OpenAPI annotation (see [`crate::openapi`]) — the same
//! wire format the IAM policy generator and guard consume. A route without
//! one is a build-time mistake: [`crate::openapi::contracts`] fails, the
//! daemon refuses to start, and the runtime guard denies the request.
//!
//! The `who.owner` contracts (read, output, stop) are owner-gated: the run's
//! owner or an org-admin, resolved by the launcher's own attribute resolver
//! over its store (ADR-0012) — the first consumer-side adoption of the
//! ownership resolver alongside the delegated-chain verification.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::Path;
use axum::extract::Query;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use serde::Deserialize;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::launch::LaunchRequest;
use crate::launch::Launcher;
use crate::state::{ArtifactRecord, RunRecord};

/// The shared API error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response.
#[derive(Debug)]
pub enum ApiError {
    /// No run with this id exists.
    NotFound(String),
    /// The request is malformed.
    BadRequest(String),
    /// The id exists with different content, or the command is in flight
    /// on another instance.
    Conflict(String),
    /// Any other failure, with its message.
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::NotFound(message) => {
                (StatusCode::NOT_FOUND, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::BadRequest(message) => {
                (StatusCode::BAD_REQUEST, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Conflict(message) => {
                (StatusCode::CONFLICT, Json(ErrorDto { error: message })).into_response()
            }
            ApiError::Internal(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorDto { error: message }),
            )
                .into_response(),
        }
    }
}

impl From<crate::launch::CommandError> for ApiError {
    fn from(error: crate::launch::CommandError) -> Self {
        match error {
            crate::launch::CommandError::NotFound(message) => ApiError::NotFound(message),
            crate::launch::CommandError::Conflict(message)
            | crate::launch::CommandError::InProgress(message) => ApiError::Conflict(message),
            crate::launch::CommandError::Failed(message) => ApiError::Internal(message),
            crate::launch::CommandError::Invalid(message) => ApiError::BadRequest(message),
        }
    }
}

/// The state every route handler works with.
pub struct AppState {
    /// The launcher pipeline.
    pub launcher: Launcher,
}

/// The full API router: the five guarded routes plus the public health
/// probe, behind the real guard.
pub fn router(state: Arc<AppState>, guard: Arc<crate::guard::GuardState>) -> axum::Router {
    Router::new()
        .route("/v0/agents", post(launch_agent))
        .route("/v0/agents/{id}", get(read_run))
        .route("/v0/agents/{id}/output", get(stream_output))
        .route("/v0/agents/{id}/stop", post(stop_run))
        .route("/v0/harnesses", get(list_harnesses))
        .route("/openapi.json", get(crate::openapi::serve))
        .route("/healthz", get(healthz))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::guard::guard_middleware,
        ))
}

/// `GET /healthz`: the daemon answers.
async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// The guard-verified caller's bearer token, read again by the handler for
/// the downstream calls the launch pipeline makes on the caller's behalf —
/// the guard verified it; this is transport, not a second decision.
#[derive(Debug, Clone)]
pub struct CallerToken(pub String);

/// Extracts the bearer token from the `Authorization` header.
///
/// # Errors
///
/// Returns a `401`-shaped error when the header carries no bearer token.
fn bearer_of(headers: &axum::http::HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::BadRequest("the request carries no Authorization header".into())
        })?;
    let token = value.strip_prefix("Bearer ").ok_or_else(|| {
        ApiError::BadRequest("the Authorization header carries no bearer token".into())
    })?;
    Ok(token.trim().to_string())
}

/// The run with its artifacts, as the read route returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunDto {
    /// The run record.
    #[serde(flatten)]
    pub run: RunRecord,
    /// The artifacts recorded on the run, newest first.
    pub artifacts: Vec<ArtifactRecord>,
    /// The deployment this run composed, when it did — the id the caller
    /// addresses the bridge with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<Uuid>,
}

/// The parsed `:id` path parameter: a `404` on malformed ids.
fn run_id(raw: String) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&raw).map_err(|e| ApiError::NotFound(format!("no such run: {raw} ({e})")))
}

/// The run's DTO with its artifacts and, when the run composed a
/// deployment, the deployment id the caller addresses the bridge with.
async fn run_dto(state: &AppState, run: RunRecord) -> Result<RunDto, ApiError> {
    let artifacts = state
        .launcher
        .store
        .artifacts(run.id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let deployment_id = state
        .launcher
        .store
        .deployment_for_run(run.id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map(|deployment| deployment.deployment_id);
    Ok(RunDto {
        run,
        artifacts,
        deployment_id,
    })
}

/// Launches an agent: authorize (the guard), mint the delegation and the
/// agent's NATS credentials, create the sandbox environment, spawn the
/// harness — the whole pipeline; the response is the running run. With a
/// caller `run_id` the launch is idempotent: a redelivery with the same
/// content replays the run (`200`), different content is a `409`.
#[utoipa::path(
    post,
    path = "/v0/agents",
    operation_id = "launch_agent",
    tag = "agents",
    request_body = LaunchRequest,
    responses(
        (status = 201, description = "The run launched; its output streams at /v0/agents/{id}/output", body = RunDto),
        (status = 200, description = "The run the caller's run_id already launched, replayed (no second delegation, environment or session)", body = RunDto),
        (status = 400, description = "No such harness or profile in the catalog", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The run_id exists with different content, or its creation is in flight on another instance", body = ErrorDto),
        (status = 500, description = "A pipeline phase failed; the run is recorded as failed", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.create",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "literal", "id": "new"}},
            // plan.json: "principals with agents.launch" — the closest
            // iam's vocabulary gets today is empty conditions: any
            // authenticated principal may launch, owning what it launches
            // (the scope-gated Who extension is a named iam follow-up).
            // self_resource stays false: the create resource id is the
            // literal "new", so a self condition would never match.
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn launch_agent(
    State(state): State<Arc<AppState>>,
    aioverload_iam::Authenticated(principal): aioverload_iam::Authenticated,
    headers: axum::http::HeaderMap,
    Json(request): Json<LaunchRequest>,
) -> Result<(StatusCode, Json<RunDto>), ApiError> {
    if request.prompt.trim().is_empty() {
        return Err(ApiError::BadRequest("the prompt must not be empty".into()));
    }
    let caller_token = bearer_of(&headers)?;
    // an AgentDeployment composes through the same journaled create face
    // (ADR-0019, ADR-0020): the pipeline branches on the deployment spec,
    // so the create's idempotence (replay, conflict, crash reconciliation)
    // covers deployments unchanged
    let outcome = state
        .launcher
        .launch(&caller_token, principal.id, &request)
        .await
        .map_err(ApiError::from)?;
    let status = if outcome.was_executed() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let run = outcome.into_inner();
    Ok((status, Json(run_dto(&state, run).await?)))
}

/// Reads one run: harness, environment, owner, status, artifacts.
#[utoipa::path(
    get,
    path = "/v0/agents/{id}",
    operation_id = "read_run",
    tag = "agents",
    params(("id" = Uuid, Path, description = "The run id")),
    responses(
        (status = 200, description = "The run", body = RunDto),
        (status = 404, description = "No run with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.read",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn read_run(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<RunDto>, ApiError> {
    let id = run_id(id)?;
    let run = state
        .launcher
        .store
        .run(id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("no such run: {id}")))?;
    Ok(Json(run_dto(&state, run).await?))
}

/// Streams a run's output as server-sent events: the durable replay from
/// the store, then the live tail while the run runs.
#[utoipa::path(
    get,
    path = "/v0/agents/{id}/output",
    operation_id = "stream_output",
    tag = "agents",
    params(("id" = Uuid, Path, description = "The run id")),
    responses(
        (status = 200, description = "The output stream: one run event per SSE data frame, ending when the run ends", content_type = "text/event-stream"),
        (status = 404, description = "No run with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.output",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn stream_output(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = run_id(id)?;
    let run = state
        .launcher
        .store
        .run(id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("no such run: {id}")))?;

    // the durable replay first, then the live tail while the run runs
    let replay = state
        .launcher
        .store
        .replay(id, 0)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let live = if run.status.is_terminal() {
        None
    } else {
        state.launcher.live.subscribe(id)
    };
    let terminal = run.status.is_terminal();
    let last_seq = replay.last().map(|event| event.seq).unwrap_or(0);
    let stream = OutputStream {
        store: state.launcher.store.clone(),
        run_id: id,
        replay: replay.into_iter(),
        live,
        last_seq,
        terminal,
        done: false,
    };
    let body = futures::stream::unfold(stream, |mut stream| async {
        if let Some(next) = stream.next_event().await {
            let mut frame = serde_json::to_vec(&next).unwrap_or_default();
            frame.push(b'\n');
            frame.push(b'\n');
            Some((Ok::<Vec<u8>, std::io::Error>(frame), stream))
        } else {
            None
        }
    });
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response())
}

/// The output stream's state: the durable replay, then the live tail,
/// re-checking the store when the live channel lags or closes.
struct OutputStream {
    store: crate::state::Store,
    run_id: Uuid,
    replay: std::vec::IntoIter<crate::state::SequencedEvent>,
    live: Option<tokio::sync::broadcast::Receiver<crate::state::SequencedEvent>>,
    last_seq: i64,
    terminal: bool,
    done: bool,
}

impl OutputStream {
    /// The next event, or `None` when the stream ends: the replay drains,
    /// the live tail follows, and a closed live channel means the run
    /// finalized — its tail is replayed from the store and the stream ends.
    async fn next_event(&mut self) -> Option<crate::state::SequencedEvent> {
        if self.done {
            return None;
        }
        loop {
            // the durable replay first
            if let Some(event) = self.replay.next() {
                self.last_seq = self.last_seq.max(event.seq);
                return Some(event);
            }
            if self.terminal {
                self.done = true;
                return None;
            }
            let Some(live) = self.live.as_mut() else {
                // the run was live when the stream opened but no live
                // channel exists: the store's replay above was everything
                self.done = true;
                return None;
            };
            match live.recv().await {
                Ok(event) => {
                    if event.seq > self.last_seq {
                        self.last_seq = event.seq;
                        return Some(event);
                    }
                    // a duplicate of the replay: skip it, keep draining
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // missed frames: recover from the durable store,
                    // skipping what already streamed
                    if let Ok(tail) = self.store.replay(self.run_id, self.last_seq).await {
                        let mut events = tail.into_iter();
                        if let Some(first) = events.next() {
                            self.last_seq = first.seq;
                            self.replay = events;
                            return Some(first);
                        }
                    }
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    // the channel closed: the run finalized — the durable
                    // tail, then the stream ends
                    self.done = true;
                    let tail = self.store.replay(self.run_id, self.last_seq).await.ok()?;
                    let mut events = tail.into_iter();
                    if let Some(first) = events.next() {
                        self.replay = events;
                        return Some(first);
                    }
                    return None;
                }
            }
        }
    }
}

/// Stops a run: the claiming stop asks the harness to cancel the session's
/// turn first (ours — a bounded grace lets the wind-down record), then
/// closes the run as `stopped` and destroys its environment. A stop that
/// loses the claim only reads the record back. With `?command_id=` the
/// stop is journaled: a redelivery replays the stored record.
#[utoipa::path(
    post,
    path = "/v0/agents/{id}/stop",
    operation_id = "stop_run",
    tag = "agents",
    params(
        ("id" = Uuid, Path, description = "The run id"),
        StopParams,
    ),
    responses(
        (status = 200, description = "The stopped run (or the run as it stands, when the stop lost the claim; replayed verbatim on a journaled redelivery)", body = RunDto),
        (status = 404, description = "No run with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
        (status = 409, description = "The command id exists with a different request, or the stop is in flight on another instance", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.stop",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn stop_run(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<StopParams>,
    headers: axum::http::HeaderMap,
) -> Result<Json<RunDto>, ApiError> {
    let id = run_id(id)?;
    // the caller's token drives the graceful bridge stop of a deployment
    // (the bridge's owner gate resolves the deployment owner from its
    // config; the caller's proof is what passes it)
    let caller_token = bearer_of(&headers).ok();
    let run = state
        .launcher
        .stop(id, params.command_id, caller_token.as_deref())
        .await
        .map_err(ApiError::from)?
        .into_inner();
    Ok(Json(run_dto(&state, run).await?))
}

/// The stop query: the caller's idempotency id.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StopParams {
    /// The caller's command id: with it, the stop is journaled — a
    /// redelivery replays the stored record instead of re-executing.
    /// Absent, the stop stays idempotent by run id.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// One harness catalog entry as the listing returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HarnessDto {
    /// The catalog id.
    pub id: String,
    /// The human-readable name.
    pub name: String,
    /// One-line description.
    pub description: String,
    /// The adapter kind driving it.
    pub kind: String,
    /// The wire/output protocol the adapter parses.
    pub protocol: String,
    /// Whether the harness speaks the Agent Client Protocol.
    pub acp: bool,
    /// Informational capabilities.
    pub capabilities: Vec<String>,
}

/// Lists the harnesses the adapter registry knows, with capabilities and
/// whether they speak ACP — the committed catalog as data.
#[utoipa::path(
    get,
    path = "/v0/harnesses",
    operation_id = "list_harnesses",
    tag = "harnesses",
    responses(
        (status = 200, description = "The harness catalog", body = [HarnessDto]),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.harnesses.list",
            "access": "signed_in",
            "resource": {"kind": "LauncherHarness", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn list_harnesses(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<HarnessDto>>, ApiError> {
    let harnesses = state
        .launcher
        .registry
        .entries()
        .into_iter()
        .map(|entry| {
            let acp = entry.speaks_acp();
            HarnessDto {
                id: entry.id,
                name: entry.name,
                description: entry.description,
                kind: entry.kind.as_str().to_string(),
                protocol: entry.protocol,
                acp,
                capabilities: entry.capabilities,
            }
        })
        .collect();
    Ok(Json(harnesses))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_run_ids_are_not_found() {
        let error = run_id("not-a-uuid".into()).unwrap_err();
        assert!(matches!(error, ApiError::NotFound(_)));
        assert!(run_id("00000000-0000-7000-8000-000000000000".into()).is_ok());
    }

    #[test]
    fn the_bearer_extracts_or_refuses() {
        let mut headers = axum::http::HeaderMap::new();
        assert!(matches!(bearer_of(&headers), Err(ApiError::BadRequest(_))));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer v4.public.x"),
        );
        assert_eq!(bearer_of(&headers).unwrap(), "v4.public.x");
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Basic zzz"),
        );
        assert!(matches!(bearer_of(&headers), Err(ApiError::BadRequest(_))));
    }
}
