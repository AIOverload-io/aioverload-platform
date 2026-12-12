//! The launcher API: six routes, every one declaring its action/resource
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
//! | `GET`  | `/v0/agents/{id}/artifacts/{artifact_id}` | `read_artifact` | `launcher.agents.read` |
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
//! The `who.owner` contracts (read, output, stop, the artifact read) are
//! owner-gated: the run's owner or an org-admin, resolved by the launcher's
//! own attribute resolver over its store (ADR-0012) — the first
//! consumer-side adoption of the ownership resolver alongside the
//! delegated-chain verification. The read actions (`read`, `output` and
//! the artifact read) additionally carry the `members` arm: the run's
//! initiator — the human the run is initiated for — reads beside the
//! owner, while `stop` stays owner-only. The artifact read shares
//! `read_run`'s action and resource byte for byte (ADR-0027 §3): one Cedar
//! decision covers the run record and its artifact bytes, and the bytes
//! travel over HTTP — never presigned credentials — per ADR-0013's
//! interactive download exception.

use std::sync::Arc;

use aioverload_shared::tracing;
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
use crate::launch::RunCommandPort;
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
    /// The artifact is tombstoned: purged by retention, inside the grace
    /// window (ADR-0027 §3).
    Gone(String),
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
            ApiError::Gone(message) => {
                (StatusCode::GONE, Json(ErrorDto { error: message })).into_response()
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
    /// The launcher pipeline (reads, artifacts and live streams).
    pub launcher: Launcher,
    /// The run command port every create/stop goes through: `LaunchDefinedAgent`
    /// (co-located worker), `JetStreamRunCommands` (split `app-api`) or the
    /// direct `Launcher` pipeline (standalone tests).
    pub commands: Arc<dyn RunCommandPort>,
}

impl AppState {
    /// Assembles the state over the launcher and its run command port.
    #[must_use]
    pub fn new(launcher: Launcher, commands: Arc<dyn RunCommandPort>) -> Self {
        Self { launcher, commands }
    }
}

/// The guarded `/v0` launcher API: all six routes when `read_only` is
/// `false`, or only the read routes when `read_only` is `true` (passive
/// data-protection mode). Public health and OpenAPI routes belong to the
/// hosting `aioverload-app`.
pub fn router(
    state: Arc<AppState>,
    guard: Arc<crate::guard::GuardState>,
    read_only: bool,
) -> axum::Router {
    let routes = if read_only {
        Router::new()
            .route("/v0/agents/{id}", get(read_run))
            .route("/v0/agents/{id}/output", get(stream_output))
            .route(
                "/v0/agents/{id}/artifacts/{artifact_id}",
                get(read_artifact),
            )
            .route("/v0/harnesses", get(list_harnesses))
    } else {
        Router::new()
            .route("/v0/agents", post(launch_agent))
            .route("/v0/agents/{id}", get(read_run))
            .route("/v0/agents/{id}/output", get(stream_output))
            .route(
                "/v0/agents/{id}/artifacts/{artifact_id}",
                get(read_artifact),
            )
            .route("/v0/agents/{id}/stop", post(stop_run))
            .route("/v0/harnesses", get(list_harnesses))
    };
    let app = routes
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::guard::guard_middleware,
        ));
    // outside the guard: the span and the request id cover denials too
    aioverload_shared::http::instrument_requests(app)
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
    // the initiator is the caller — set internally, never a public
    // request field (the body's deny_unknown_fields refuses one)
    let outcome = state
        .commands
        .create(
            Some(&caller_token),
            principal.id,
            Some(principal.id),
            &request,
        )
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
            // the owner, the initiator (the members arm) or an org-admin
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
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

/// Reads one artifact's bytes: the guarded download of ADR-0027 §3. The
/// same Cedar decision as the run record (`launcher.agents.read`, owner or
/// org-admin) covers the bytes, audited per read at the service — the
/// platform holds the only S3 credentials and hands out no presigned URLs.
/// The body streams (`into_stream`), so memory stays constant whatever the
/// artifact's size; a single byte range rides `get_opts` + `into_stream`
/// too, never the materializing `get_range`/`bytes()`.
#[utoipa::path(
    get,
    path = "/v0/agents/{id}/artifacts/{artifact_id}",
    operation_id = "read_artifact",
    tag = "agents",
    params(
        ("id" = Uuid, Path, description = "The run id"),
        ("artifact_id" = Uuid, Path, description = "The artifact id"),
    ),
    responses(
        (status = 200, description = "The full artifact bytes, streamed", content_type = "application/octet-stream"),
        (status = 206, description = "The requested byte range, streamed (a range end past EOF is clamped per RFC 7233)", content_type = "application/octet-stream"),
        (status = 404, description = "No such run or artifact — uniform, no cross-run existence oracle", body = ErrorDto),
        (status = 410, description = "The artifact was purged by retention (tombstoned, inside the grace window)", body = ErrorDto),
        (status = 416, description = "The requested range is unsatisfiable", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.read",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "path_param", "name": "id"}},
            // the owner, the initiator (the members arm) or an org-admin
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn read_artifact(
    State(state): State<Arc<AppState>>,
    Path((id, artifact_id)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let run_id = run_id(id)?;
    let artifact_id = Uuid::parse_str(&artifact_id)
        .map_err(|e| ApiError::NotFound(format!("no such artifact ({e})")))?;
    let lookup = state
        .launcher
        .store
        .artifact(run_id, artifact_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("no such artifact on run {run_id}")))?;
    // a tombstoned artifact answers 410 without touching the object store
    if lookup.deleted_at.is_some() {
        return Err(ApiError::Gone(format!(
            "the artifact {artifact_id} was purged by retention"
        )));
    }
    let artifacts = state.launcher.artifacts.as_ref().ok_or_else(|| {
        ApiError::Internal(
            "the artifact is recorded but no artifacts object store is configured (artifacts.s3)"
                .to_string(),
        )
    })?;
    let record = &lookup.record;

    // the single-range contract of RFC 7233: a malformed or multi-range
    // header is ignored and the full object serves
    let requested = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_range_header);
    let resolved = match requested {
        None => None,
        Some(requested) => {
            // the range resolves against the recorded size; a legacy row
            // (NULL size_bytes) costs one head()
            let size = match record.size_bytes {
                Some(size) => size.max(0) as u64,
                None => match artifacts
                    .size(&record.uri)
                    .await
                    .map_err(|e| ApiError::Internal(e.to_string()))?
                {
                    Some(size) => size,
                    None => return Err(object_missing(&state, run_id, artifact_id).await),
                },
            };
            match resolve_range(requested, size) {
                Ok(resolved) => Some(resolved),
                Err(()) => {
                    let mut response = (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        [(header::CONTENT_RANGE, format!("bytes */{size}"))],
                        Json(ErrorDto {
                            error: format!(
                                "the requested range is unsatisfiable for a {size}-byte artifact"
                            ),
                        }),
                    )
                        .into_response();
                    // the 416 carries the same protective headers as the
                    // 200/206 paths: the artifact's sensitivity does not
                    // depend on the range being satisfiable
                    let headers = response.headers_mut();
                    headers.insert(
                        "x-content-type-options",
                        axum::http::HeaderValue::from_static("nosniff"),
                    );
                    headers.insert(
                        header::CACHE_CONTROL,
                        axum::http::HeaderValue::from_static("private, no-store"),
                    );
                    return Ok(response);
                }
            }
        }
    };

    let result = artifacts
        .stream(&record.uri, resolved.as_ref().map(|r| r.range.clone()))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let Some(result) = result else {
        return Err(object_missing(&state, run_id, artifact_id).await);
    };

    let (status, length) = match &resolved {
        Some(resolved) => (StatusCode::PARTIAL_CONTENT, resolved.length),
        None => (StatusCode::OK, result.meta.size),
    };
    // every served header value is either a static string or validated
    // here: a poisoned row degrades to the safe fallback, never to an
    // injected header
    let content_type = record
        .content_type
        .as_deref()
        .and_then(|value| axum::http::HeaderValue::from_str(value).ok())
        .unwrap_or_else(|| axum::http::HeaderValue::from_static("application/octet-stream"));
    let filename = download_filename(&record.uri);
    let mut response =
        (status, axum::body::Body::from_stream(result.into_stream())).into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(header::CONTENT_TYPE, content_type);
    response_headers.insert(
        header::CONTENT_LENGTH,
        axum::http::HeaderValue::from(length),
    );
    response_headers.insert(
        header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("attachment")),
    );
    response_headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    response_headers.insert(
        header::ACCEPT_RANGES,
        axum::http::HeaderValue::from_static("bytes"),
    );
    response_headers.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    if let Some(resolved) = &resolved {
        response_headers.insert(
            header::CONTENT_RANGE,
            axum::http::HeaderValue::from_str(&resolved.content_range)
                .unwrap_or_else(|_| axum::http::HeaderValue::from_static("bytes */*")),
        );
    }
    Ok(response)
}

/// The object-miss re-read of ADR-0027 §3: the retention race (tombstone,
/// object delete and hard delete landing between the row read and the
/// object get) is expected, so a missing object is not immediately
/// corruption — the row is re-read once: tombstoned meanwhile → 410,
/// hard-deleted meanwhile → 404, still live → a 500 naming the true
/// corruption, never guessed at.
async fn object_missing(state: &AppState, run_id: Uuid, artifact_id: Uuid) -> ApiError {
    match state.launcher.store.artifact(run_id, artifact_id).await {
        Ok(Some(lookup)) if lookup.deleted_at.is_some() => ApiError::Gone(format!(
            "the artifact {artifact_id} was purged by retention"
        )),
        Ok(Some(_)) => ApiError::Internal(format!(
            "the artifact {artifact_id} is recorded but its bytes are missing from the object store"
        )),
        Ok(None) => ApiError::NotFound(format!("no such artifact on run {run_id}")),
        Err(e) => ApiError::Internal(e.to_string()),
    }
}

/// One parsed single-range request (RFC 7233): `bytes=start-end`,
/// `bytes=start-` or `bytes=-suffix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedRange {
    /// `bytes=start-end` — both bounds, the end inclusive.
    Bounded(u64, u64),
    /// `bytes=start-` — from the start to the object's end.
    From(u64),
    /// `bytes=-suffix` — the last `suffix` bytes.
    Suffix(u64),
}

/// Parses a single-range `Range` header. `None` — the header is ignored
/// and the full object serves, per RFC 7233 — when the unit is not
/// `bytes`, the syntax is malformed, or the header carries a multi-range
/// (no multipart/byteranges in v0, ADR-0027 §3).
fn parse_range_header(raw: &str) -> Option<RequestedRange> {
    let trimmed = raw.trim();
    let spec = trimmed
        .get(..6)
        .filter(|unit| unit.eq_ignore_ascii_case("bytes="))
        .map(|_| &trimmed[6..])?;
    if spec.contains(',') {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    let (start, end) = (start.trim(), end.trim());
    if start.is_empty() {
        return end.parse().ok().map(RequestedRange::Suffix);
    }
    let start: u64 = start.parse().ok()?;
    if end.is_empty() {
        return Some(RequestedRange::From(start));
    }
    let end: u64 = end.parse().ok()?;
    if end < start {
        return None;
    }
    Some(RequestedRange::Bounded(start, end))
}

/// One resolved range: the object-store range (end exclusive), the
/// Content-Range header value and the exact length.
#[derive(Debug)]
struct ResolvedRange {
    /// The range handed to `get_opts`.
    range: aioverload_shared::object_store::GetRange,
    /// The `Content-Range` header value.
    content_range: String,
    /// The range length, for `Content-Length`.
    length: u64,
}

/// Resolves one parsed range against the object size (RFC 7233): a range
/// end past EOF clamps to the size (206 with the clamped Content-Range);
/// a start at or past the size — and any range on an empty object — is
/// unsatisfiable (416).
fn resolve_range(requested: RequestedRange, size: u64) -> Result<ResolvedRange, ()> {
    let (start, end) = match requested {
        RequestedRange::Bounded(start, end) => {
            if start >= size {
                return Err(());
            }
            (start, end.min(size - 1))
        }
        RequestedRange::From(start) => {
            if start >= size {
                return Err(());
            }
            (start, size - 1)
        }
        RequestedRange::Suffix(suffix) => {
            if suffix == 0 || size == 0 {
                return Err(());
            }
            (size.saturating_sub(suffix), size - 1)
        }
    };
    Ok(ResolvedRange {
        range: aioverload_shared::object_store::GetRange::Bounded(start..end + 1),
        content_range: format!("bytes {start}-{end}/{size}"),
        length: end + 1 - start,
    })
}

/// The download filename: the object key's basename — server-built at
/// upload as `<kind>-<artifact_id>.<ext>` — sanitized to a strict filename
/// alphabet, so a poisoned row can never inject into the
/// Content-Disposition header (ADR-0027 §3: a server-built name, never
/// client input).
fn download_filename(uri: &str) -> String {
    let basename = uri.rsplit('/').next().unwrap_or("artifact");
    let sanitized: String = basename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "artifact".to_string()
    } else {
        sanitized
    }
}

/// How often an output stream with no local live event polls the durable
/// store — bounds cross-replica follow latency without busy-looping.
const OUTPUT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);

/// The output resume query: reconnect after an already-received `seq`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OutputParams {
    /// Resume strictly after this per-run sequence number (absent or 0
    /// replays from the first event). The `Last-Event-ID` header is used
    /// when the query parameter is absent.
    #[serde(default)]
    pub after_seq: Option<i64>,
}

/// Streams a run's output as server-sent events: the durable replay from
/// `after_seq`, then the live tail while the run runs — on ANY api replica,
/// following durable `run_events` by `seq` when no local live channel
/// exists, and closing after the terminal run's last event.
#[utoipa::path(
    get,
    path = "/v0/agents/{id}/output",
    operation_id = "stream_output",
    tag = "agents",
    params(("id" = Uuid, Path, description = "The run id"), OutputParams),
    responses(
        (status = 200, description = "The output stream: one JSON SequencedEvent per blank-line-separated frame, ending after the terminal run's last event", content_type = "text/event-stream"),
        (status = 404, description = "No run with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "launcher.agents.output",
            "access": "signed_in",
            "resource": {"kind": "LauncherRun", "selector": {"from": "path_param", "name": "id"}},
            // the owner, the initiator (the members arm) or an org-admin
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true, "members": true}
        }))
    )
)]
async fn stream_output(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<OutputParams>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let id = run_id(id)?;
    let run = state
        .launcher
        .store
        .run(id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("no such run: {id}")))?;
    let after_seq = params
        .after_seq
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|value| value.to_str().ok())
                .and_then(|raw| raw.trim().parse::<i64>().ok())
        })
        .unwrap_or(0)
        .max(0);

    // the durable replay first; any active run (on any replica) then
    // follows durable `run_events` by seq, using the local broadcast only
    // as a low-latency fast path
    let replay = state
        .launcher
        .store
        .replay(id, after_seq)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let terminal = run.status.is_terminal();
    let live = if terminal {
        None
    } else {
        state.launcher.live.subscribe(id)
    };
    let stream = OutputStream {
        store: state.launcher.store.clone(),
        run_id: id,
        replay: replay.into_iter(),
        live,
        last_seq: after_seq,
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

/// The output stream's state: the durable replay from `after_seq`, then a
/// gap-free, duplicate-free follow across any api replica.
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
    /// The next event, or `None` once the terminal run's last event has
    /// streamed. A local broadcast event is returned directly only when it
    /// is the exact next `seq` (it was committed to Postgres before being
    /// broadcast); any gap, lag or absent channel reads durable `run_events`
    /// after `last_seq`, so reconnects and cross-replica reads never skip
    /// or duplicate an event.
    async fn next_event(&mut self) -> Option<crate::state::SequencedEvent> {
        if self.done {
            return None;
        }
        loop {
            for event in self.replay.by_ref() {
                if event.seq > self.last_seq {
                    self.last_seq = event.seq;
                    return Some(event);
                }
            }
            if self.terminal {
                self.done = true;
                return None;
            }
            if let Some(live) = self.live.as_mut() {
                match live.try_recv() {
                    Ok(event) => {
                        if event.seq <= self.last_seq {
                            continue;
                        }
                        if event.seq == self.last_seq + 1 {
                            self.last_seq = event.seq;
                            return Some(event);
                        }
                        // a gap: fall through to the durable read below
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
                    Err(
                        tokio::sync::broadcast::error::TryRecvError::Lagged(_)
                        | tokio::sync::broadcast::error::TryRecvError::Closed,
                    ) => {
                        // never terminate early on a closed/lagged local
                        // channel: follow from durable events instead
                        self.live = None;
                    }
                }
            }
            match self.store.replay(self.run_id, self.last_seq).await {
                Ok(tail) if !tail.is_empty() => {
                    self.replay = tail.into_iter();
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(error = %error, run = %self.run_id, "output follow read failed; retrying");
                    tokio::time::sleep(OUTPUT_POLL_INTERVAL).await;
                    continue;
                }
            }
            match self.store.run_status(self.run_id).await {
                Ok(Some(status)) if status.is_terminal() => {
                    self.terminal = true;
                    // `finish` commits after the last event append, so one
                    // final durable read drains the complete tail
                    if let Ok(tail) = self.store.replay(self.run_id, self.last_seq).await
                        && !tail.is_empty()
                    {
                        self.replay = tail.into_iter();
                        continue;
                    }
                    self.done = true;
                    return None;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(error = %error, run = %self.run_id, "output status probe failed; retrying");
                }
            }
            tokio::time::sleep(OUTPUT_POLL_INTERVAL).await;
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
    aioverload_iam::Authenticated(principal): aioverload_iam::Authenticated,
    Path(id): Path<String>,
    Query(params): Query<StopParams>,
    headers: axum::http::HeaderMap,
) -> Result<Json<RunDto>, ApiError> {
    let id = run_id(id)?;
    // the caller's token drives the graceful bridge stop of a deployment
    let caller_token = bearer_of(&headers).ok();
    let run = state
        .commands
        .stop(caller_token.as_deref(), principal.id, id, params.command_id)
        .await
        .map_err(ApiError::from)?
        .into_inner();
    Ok(Json(run_dto(&state, run).await?))
}

/// Extracts the bearer token from the `Authorization` header.
///
/// # Errors
///
/// Returns a `400`-shaped error when the header carries no bearer token.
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
    fn range_headers_parse_the_single_range_shapes() {
        assert_eq!(
            parse_range_header("bytes=0-99"),
            Some(RequestedRange::Bounded(0, 99))
        );
        assert_eq!(
            parse_range_header("bytes=42-"),
            Some(RequestedRange::From(42))
        );
        assert_eq!(
            parse_range_header("bytes=-512"),
            Some(RequestedRange::Suffix(512))
        );
        assert_eq!(
            parse_range_header("BYTES=1-2"),
            Some(RequestedRange::Bounded(1, 2)),
            "the unit is case-insensitive"
        );
        // everything else is ignored: the full 200 serves (RFC 7233)
        for ignored in [
            "bytes=0-1,3-4",                     // multi-range: no multipart/byteranges in v0
            "bytes=abc",                         // no dash at all
            "bytes=5-2",                         // inverted
            "bytes=-",                           // empty both sides
            "bytes=-0x10",                       // not a number
            "items=0-5",                         // an unknown unit
            "bytes=1.5-2",                       // not integers
            "bytes=99999999999999999999999999-", // overflows u64
        ] {
            assert_eq!(parse_range_header(ignored), None, "`{ignored}` is ignored");
        }
    }

    #[test]
    fn ranges_resolve_with_clamping_and_refusals() {
        // a bounded range inside the object
        let resolved = resolve_range(RequestedRange::Bounded(2, 5), 10).unwrap();
        assert_eq!(resolved.content_range, "bytes 2-5/10");
        assert_eq!(resolved.length, 4);
        assert_eq!(
            resolved.range,
            aioverload_shared::object_store::GetRange::Bounded(2..6)
        );
        // an end past EOF clamps to the size (RFC 7233)
        let resolved = resolve_range(RequestedRange::Bounded(2, 99), 10).unwrap();
        assert_eq!(resolved.content_range, "bytes 2-9/10");
        assert_eq!(resolved.length, 8);
        // an open range runs to the end
        let resolved = resolve_range(RequestedRange::From(7), 10).unwrap();
        assert_eq!(resolved.content_range, "bytes 7-9/10");
        assert_eq!(resolved.length, 3);
        // a suffix takes the last n bytes, clamped to the whole object
        let resolved = resolve_range(RequestedRange::Suffix(4), 10).unwrap();
        assert_eq!(resolved.content_range, "bytes 6-9/10");
        let resolved = resolve_range(RequestedRange::Suffix(99), 10).unwrap();
        assert_eq!(resolved.content_range, "bytes 0-9/10");
        // unsatisfiable: a start at or past the size, a zero suffix, and
        // any range on an empty object
        assert!(resolve_range(RequestedRange::Bounded(10, 11), 10).is_err());
        assert!(resolve_range(RequestedRange::From(10), 10).is_err());
        assert!(resolve_range(RequestedRange::Suffix(0), 10).is_err());
        assert!(resolve_range(RequestedRange::Bounded(0, 0), 0).is_err());
        assert!(resolve_range(RequestedRange::From(0), 0).is_err());
        assert!(resolve_range(RequestedRange::Suffix(1), 0).is_err());
    }

    #[test]
    fn the_download_filename_never_carries_injection() {
        assert_eq!(
            download_filename("launcher/runs/x/output-log-018f.jsonl"),
            "output-log-018f.jsonl"
        );
        assert_eq!(
            download_filename("a/b/change-set-1.json"),
            "change-set-1.json"
        );
        // a poisoned row degrades to a sanitized name — no quotes, no
        // CRLF, no path segments
        assert_eq!(
            download_filename("p/runs/x/ev\"il\r\nX-Evil: 1\r\n\r\n.json"),
            "ev_il__X-Evil__1____.json"
        );
        assert_eq!(download_filename(""), "artifact");
        assert_eq!(download_filename("trailing/"), "artifact");
    }
}
