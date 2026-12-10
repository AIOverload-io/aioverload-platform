//! The session API: create sessions, send messages with streamed
//! events, stop turns, replay events — every route through the IAM
//! guard.
//!
//! # The routes (v0, unstable)
//!
//! | Method  | Path                          | Operation       | Action                     |
//! |---------|-------------------------------|-----------------|----------------------------|
//! | `POST`  | `/v0/sessions`                 | `create_session`| `harness.sessions.create`  |
//! | `GET`   | `/v0/sessions/{id}`           | `read_session`  | `harness.sessions.read`    |
//! | `POST`  | `/v0/sessions/{id}/messages`  | `send_message`  | `harness.sessions.message` |
//! | `POST`  | `/v0/sessions/{id}/stop`      | `stop_turn`     | `harness.sessions.stop`    |
//! | `GET`   | `/v0/sessions/{id}/events`    | `stream_events` | `harness.sessions.events`  |
//!
//! # The action/resource contract
//!
//! Every route carries its route contract
//! ([`aioverload_iam::guard::RouteContract`]) as the `x-aioverload-contract`
//! extension of its OpenAPI annotation (see [`crate::openapi`]) — the same
//! wire format the IAM policy generator and guard consume. A route without
//! a contract is a build-time mistake: [`crate::openapi::contracts`] fails,
//! the daemon refuses to start, and the runtime guard denies the request.
//!
//! # The guard
//!
//! Every request passes [`crate::guard::guard_middleware`] — the
//! consumer-side wiring of the real iam guard (the sandbox's accepted
//! composition, mirrored). Deny by default, audit everything, fail
//! closed; see [`crate::guard`] for the delegation-chain verification
//! and the session-ownership resolver (both ADR-0012, adopted from the
//! sandbox's and launcher's landed pattern).
//!
//! # The streams
//!
//! `POST /v0/sessions/{id}/messages` answers with the turn's event
//! stream — one session event per NDJSON line, from the user `message`
//! through every `tool_call`/`tool_result` to the closing `exit`.
//! `GET /v0/sessions/{id}/events` replays the stored history first, then
//! follows the live turn when one runs, and closes when it ends.

use std::sync::Arc;

use aioverload_iam::authorizer::Authenticated;
use aioverload_iam::principal::Principal;
use axum::Json;
use axum::Router;
use axum::extract::Extension;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;
use futures::StreamExt;
use serde::Deserialize;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::agent_loop::{TurnContext, TurnHub, TurnLimits, TurnMessage, run_turn};
use crate::permissions::ToolGate;
use crate::providers::{CompletionProvider, ModelRegistry};
use crate::session::{
    SOURCE, SessionEvent, SessionEvents, SessionRecord, SessionStatus, SessionStore,
};
use crate::tools::ToolRegistry;

/// The shared API error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorDto {
    /// The human-readable error.
    pub error: String,
}

/// One API error mapped to a response: unknown sessions are `404`,
/// invalid requests `400`, a session already running a turn `409`,
/// everything else `500` with the message.
#[derive(Debug)]
pub enum ApiError {
    /// No session with this id exists.
    NotFound(String),
    /// The request is invalid.
    BadRequest(String),
    /// The session already runs a turn; the caller must stop it first.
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

/// The state every route handler works with.
pub struct AppState {
    /// The session store (Postgres, SQL-first).
    pub store: SessionStore,
    /// The session event pipeline: store, bus, rollout log.
    pub events: Arc<SessionEvents>,
    /// The tool registry: the catalog plus the MCP bridges.
    pub registry: Arc<ToolRegistry>,
    /// The Cedar gate over every tool call.
    pub gate: ToolGate,
    /// The model registry: profiles from the committed catalog plus
    /// configuration.
    pub models: Arc<ModelRegistry>,
    /// The session providers, connected at session creation. Ops note:
    /// an entry is added on first use and never removed — the v0 plan
    /// has no session-delete route — so a long-lived daemon holds one
    /// connected provider per session it has ever served; restart the
    /// daemon to reclaim them (the next message reconnects lazily, the
    /// same as after a crash).
    pub providers: std::sync::Mutex<std::collections::BTreeMap<Uuid, Arc<dyn CompletionProvider>>>,
    /// The active turns.
    pub turns: TurnHub,
    /// The turn limits.
    pub limits: TurnLimits,
}

impl AppState {
    /// Assembles the state.
    #[must_use]
    pub fn new(
        store: SessionStore,
        events: Arc<SessionEvents>,
        registry: Arc<ToolRegistry>,
        gate: ToolGate,
        models: Arc<ModelRegistry>,
        limits: TurnLimits,
    ) -> Self {
        AppState {
            store,
            events,
            registry,
            gate,
            models,
            providers: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            turns: TurnHub::new(),
            limits,
        }
    }

    /// One session's provider: the connected one when the daemon holds
    /// it, a fresh connection otherwise (after a restart, the session
    /// reconnects lazily).
    ///
    /// # Errors
    ///
    /// Returns the connection error when the profile or model cannot be
    /// connected — surfaced as a bad request, honestly.
    pub async fn provider(
        &self,
        session: &SessionRecord,
    ) -> Result<Arc<dyn CompletionProvider>, ApiError> {
        let held = self
            .providers
            .lock()
            .expect("the provider registry lock")
            .get(&session.id)
            .cloned();
        if let Some(provider) = held {
            return Ok(provider);
        }
        let provider = self
            .models
            .connect(&session.provider_profile, &session.model)
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        self.providers
            .lock()
            .expect("the provider registry lock")
            .insert(session.id, provider.clone());
        Ok(provider)
    }
}

/// The session-create request: the provider profile and model the
/// session runs, its system prompt, the sandbox environment it is bound
/// to, and its declared tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    /// The provider profile from the model catalog, e.g. `mistral`.
    pub provider_profile: String,
    /// The model within the profile, e.g. `mistral-small-latest`.
    pub model: String,
    /// The system prompt every turn runs with; empty means none.
    #[serde(default)]
    pub system_prompt: String,
    /// The sandbox environment the session is bound to, when there is one.
    #[serde(default)]
    pub env_id: Option<Uuid>,
    /// The declared tool names, resolved against the tool registry.
    #[serde(default)]
    pub tools: Vec<String>,
    /// The client-generated session id (ADR-0016): the idempotency key of
    /// the creation — the same id with the same content replays the
    /// created session, different content is a `409`. Absent, the daemon
    /// generates the id and the call is a plain creation.
    #[serde(default)]
    pub session_id: Option<Uuid>,
}

/// The send-message request: one user message, one turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageRequest {
    /// The message text.
    pub content: String,
    /// The caller-supplied command id (ADR-0016): the idempotency key of
    /// the message — a redelivery replays the turn's stored events, never
    /// a second turn. Absent, the turn is not journaled.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The stop request: the caller-supplied command id, when the stop must
/// be idempotent (ADR-0016). The body is optional as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StopRequest {
    /// The idempotency key of the stop: a redelivery replays the recorded
    /// outcome, never a second effect. Absent, the stop is not journaled.
    #[serde(default)]
    pub command_id: Option<Uuid>,
}

/// The stop response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StopResponse {
    /// Whether a running turn was found and cancelled.
    pub stopped: bool,
}

/// The service router: the five guarded session routes plus the health
/// probe and the OpenAPI document, behind the real guard, served as
/// handed over — the `/v0` paths live in the routes themselves, the
/// same wire paths the contracts declare (and the same mounting the
/// accepted siblings use: a nested mount would strip the version
/// prefix before the guard could match its contracts).
pub fn router(state: Arc<AppState>, guard: Arc<crate::guard::GuardState>) -> axum::Router {
    let app = Router::new()
        .route("/v0/sessions", axum::routing::post(create_session))
        .route("/v0/sessions/{id}", axum::routing::get(read_session))
        .route(
            "/v0/sessions/{id}/messages",
            axum::routing::post(send_message),
        )
        .route("/v0/sessions/{id}/stop", axum::routing::post(stop_turn))
        .route(
            "/v0/sessions/{id}/events",
            axum::routing::get(stream_events),
        )
        .route("/openapi.json", axum::routing::get(crate::openapi::serve))
        .route("/healthz", axum::routing::get(healthz))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::guard::guard_middleware,
        ));
    // outside the guard: the span and the request id cover denials too
    aioverload_shared::http::instrument_requests(app)
}

/// `GET /healthz`: the daemon answers.
async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// The parsed `:id` path parameter: a `404` on malformed ids.
fn session_id(raw: String) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&raw).map_err(|e| ApiError::NotFound(format!("no such session: {raw} ({e})")))
}

/// Creates a session bound to a provider profile, a model and declared
/// tools.
#[utoipa::path(
    post,
    path = "/v0/sessions",
    operation_id = "create_session",
    tag = "sessions",
    request_body = CreateSessionRequest,
    responses(
        (status = 201, description = "The session was created", body = SessionRecord),
        (status = 200, description = "The session already existed with this id and content: the stored record, replayed", body = SessionRecord),
        (status = 400, description = "The profile, model or tools are invalid", body = ErrorDto),
        (status = 409, description = "The session id exists with different content, or its creation is in flight elsewhere", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "harness.sessions.create",
            "access": "signed_in",
            "resource": {"kind": "HarnessSession", "selector": {"from": "literal", "id": "new"}},
            // any authenticated principal may create, owning what it
            // creates: a session an agent creates for its delegator
            // belongs to the delegator — the guard substitutes the
            // principal before the handler runs (ADR-0012). self_resource
            // must stay false: the create resource id is the literal
            // "new".
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
async fn create_session(
    State(state): State<Arc<AppState>>,
    Authenticated(principal): Authenticated,
    Json(request): Json<CreateSessionRequest>,
) -> Result<(StatusCode, Json<SessionRecord>), ApiError> {
    if request.provider_profile.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "the provider profile must not be empty".into(),
        ));
    }
    if request.model.trim().is_empty() {
        return Err(ApiError::BadRequest("the model must not be empty".into()));
    }
    // The declared tools must all resolve before the session exists.
    let tools = state
        .registry
        .resolve_session_tools(&request.tools)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    // The provider must connect before the session is usable — a bad
    // profile or a missing credential fails the creation, not the first
    // turn.
    let provider = state
        .models
        .connect(&request.provider_profile, &request.model)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let session = SessionRecord {
        id: request.session_id.unwrap_or_else(Uuid::now_v7),
        principal_id: principal.id,
        provider_profile: request.provider_profile,
        model: request.model,
        system_prompt: request.system_prompt,
        env_id: request.env_id,
        tools: tools.iter().map(|tool| tool.name.clone()).collect(),
        status: SessionStatus::Active,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    // The journaled path (ADR-0016): a client-generated id makes the
    // creation idempotent — the replay returns the stored record without
    // re-registering the provider, re-anchoring the taxonomy or
    // re-publishing the lifecycle.
    if request.session_id.is_some() {
        let content = crate::ops::CreateContent {
            session_id: session.id,
            provider_profile: session.provider_profile.clone(),
            model: session.model.clone(),
            system_prompt: session.system_prompt.clone(),
            env_id: session.env_id,
            tools: session.tools.clone(),
            principal_id: session.principal_id,
        };
        return match crate::ops::create_session(&state.store, &content).await {
            Ok(outcome) => {
                let executed = outcome.was_executed();
                finish_create(&state, outcome.into_inner(), provider, executed).await
            }
            Err(error) => Err(match_ops_error(error)),
        };
    }

    let stored = state
        .store
        .insert_session(&session)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    finish_create(&state, stored, provider, true).await
}

/// The shared tail of a creation: the created line, the provider
/// registration, the taxonomy anchor and the lifecycle publish — only when
/// this call executed the creation (a replay must not double any of them),
/// with the honest status code (`201` created, `200` replayed).
async fn finish_create(
    state: &Arc<AppState>,
    stored: SessionRecord,
    provider: Arc<dyn crate::providers::CompletionProvider>,
    executed: bool,
) -> Result<(StatusCode, Json<SessionRecord>), ApiError> {
    if !executed {
        return Ok((StatusCode::OK, Json(stored)));
    }
    // the session is the harness's unit of work: its creation opens the
    // lifecycle, the turn lines and the exit close it. `executed` is exactly
    // "this call created it", so a replay stays silent — and every creation
    // path (journaled, plain, the NATS command's own tail) lands here or logs
    // the same line itself. The system prompt is never logged
    aioverload_shared::tracing::info!(
        session = %stored.id,
        provider_profile = %stored.provider_profile,
        model = %stored.model,
        "the session was created"
    );
    state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(stored.id, provider);

    // The taxonomy anchor and the canonical platform lifecycle event.
    let recorded = state
        .events
        .record(SessionEvent::new(
            crate::session::SessionEventData::Started(crate::session::SessionStarted {
                session_id: stored.id,
                seq: 0,
                at: chrono::Utc::now(),
                provider_profile: stored.provider_profile.clone(),
                model: stored.model.clone(),
                tools: stored.tools.clone(),
                principal_id: stored.principal_id,
            }),
        ))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    if let crate::session::EventAppend::RefusedQuota(limit) = recorded {
        // a fresh session's counters are zero: only a misconfigured quota
        // refuses the anchor — explicit, never silent (ADR-0027 §6)
        return Err(ApiError::Internal(format!(
            "the session's started event was refused: session event quota exceeded ({})",
            limit.config_key()
        )));
    }
    publish_lifecycle(&state.events, &stored).await;

    Ok((StatusCode::CREATED, Json(stored)))
}

/// Maps one operation error to the API's shape.
fn match_ops_error(error: crate::ops::OpsError) -> ApiError {
    match error {
        crate::ops::OpsError::NotFound(message) => ApiError::NotFound(message),
        crate::ops::OpsError::Conflict(message) | crate::ops::OpsError::InProgress(message) => {
            ApiError::Conflict(message)
        }
        crate::ops::OpsError::Failed(message) => ApiError::Internal(message),
    }
}

/// The canonical `session.v0.started` lifecycle publish — best effort,
/// like every platform lifecycle event.
async fn publish_lifecycle(events: &Arc<SessionEvents>, session: &SessionRecord) {
    let payload = crate::session::lifecycle_started(session);
    let subject = aioverload_events::lifecycle::SESSION_STARTED
        .subject()
        .expect("the lifecycle registry's subject");
    let envelope = aioverload_events::events::EventEnvelope::new(SOURCE.to_string(), payload);
    if let Err(error) = events_bus(events).publish(&subject, &envelope).await {
        aioverload_shared::tracing::warn!(
            error = %error,
            "the canonical session lifecycle event could not be published"
        );
    }
}

/// The bus behind the event pipeline — exposed for the lifecycle
/// publish, which bypasses the session-event door on purpose (it is the
/// platform's own vocabulary, not the taxonomy's).
fn events_bus(events: &Arc<SessionEvents>) -> &aioverload_events::EventBus {
    events.bus()
}

/// Reads one session.
#[utoipa::path(
    get,
    path = "/v0/sessions/{id}",
    operation_id = "read_session",
    tag = "sessions",
    params(("id" = Uuid, Path, description = "The session id")),
    responses(
        (status = 200, description = "The session", body = SessionRecord),
        (status = 404, description = "No session with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "harness.sessions.read",
            "access": "signed_in",
            "resource": {"kind": "HarnessSession", "selector": {"from": "path_param", "name": "id"}},
            // the session's owner (its creating principal) or an org-admin
            // (ADR-0012 — the owner arm resolves through the guard's
            // SessionAttributeResolver at decision time)
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn read_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<SessionRecord>, ApiError> {
    let id = session_id(id)?;
    let session = state
        .store
        .get_session(id)
        .await
        .map_err(match_store_error)?;
    Ok(Json(session))
}

/// Sends one message and streams the turn's events back as NDJSON (one
/// session event per line, ending with the `exit` event).
#[utoipa::path(
    post,
    path = "/v0/sessions/{id}/messages",
    operation_id = "send_message",
    tag = "sessions",
    params(("id" = Uuid, Path, description = "The session id")),
    request_body = SendMessageRequest,
    responses(
        (status = 200, description = "The turn's event stream: one session event JSON object per line", content_type = "application/x-ndjson"),
        (status = 404, description = "No session with this id", body = ErrorDto),
        (status = 409, description = "The session already runs a turn; stop it first", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "harness.sessions.message",
            "access": "signed_in",
            "resource": {"kind": "HarnessSession", "selector": {"from": "path_param", "name": "id"}},
            // the session's owner (its creating principal) or an org-admin
            // (ADR-0012 — the owner arm resolves through the guard's
            // SessionAttributeResolver at decision time)
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn send_message(
    State(state): State<Arc<AppState>>,
    Authenticated(principal): Authenticated,
    bearer: Option<Extension<crate::guard::VerifiedBearer>>,
    Path(id): Path<String>,
    Json(request): Json<SendMessageRequest>,
) -> Result<Response, ApiError> {
    let id = session_id(id)?;
    if request.content.trim().is_empty() {
        return Err(ApiError::BadRequest("the message must not be empty".into()));
    }
    let session = state
        .store
        .get_session(id)
        .await
        .map_err(match_store_error)?;
    if session.status != SessionStatus::Active {
        return Err(ApiError::BadRequest(format!(
            "the session `{id}` is stopped and accepts no more messages"
        )));
    }

    // The journaled path (ADR-0016): a caller-supplied command id makes
    // the message idempotent — a redelivery replays the turn's stored
    // events, never a second turn.
    let command_id = request.command_id;
    if let Some(command_id) = command_id {
        match crate::ops::begin_message(&state.store, id, command_id, &request.content).await {
            Ok(crate::ops::MessagePlan::Replay { events, .. }) => {
                return Ok(event_replay_response(events).await);
            }
            Ok(crate::ops::MessagePlan::Fresh) => {}
            Err(error) => return Err(match_ops_error(error)),
        }
    }

    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: request.content,
    };
    // A provider that cannot connect fails the request before the turn
    // starts: on the journaled path the command is transiently failed —
    // the turn provably never ran, so a redelivery takes it over
    // immediately instead of waiting out the lease.
    let provider = match state.provider(&session).await {
        Ok(provider) => provider,
        Err(error) => {
            if let Some(command_id) = command_id {
                let reason = match &error {
                    ApiError::BadRequest(message) => message.clone(),
                    _ => "the session's provider could not be connected".to_string(),
                };
                let _ = crate::ops::fail_message(
                    &state.store,
                    command_id,
                    id,
                    message.message_id,
                    &reason,
                )
                .await;
            }
            return Err(error);
        }
    };

    let (live, receiver) = tokio::sync::broadcast::channel::<Arc<SessionEvent>>(64);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = crate::agent_loop::TurnHandle {
        cancel: cancel.clone(),
        live: live.clone(),
    };
    // The check-and-insert under one lock: two senders racing one
    // session cannot both register — the loser gets the running turn's
    // `409`, never a silently overwritten turn.
    if state.turns.try_register(id, handle).is_err() {
        // the command stays retryable: the running turn is another
        // command's, and a redelivery takes over once the session frees
        if let Some(command_id) = command_id {
            let _ = crate::ops::fail_message(
                &state.store,
                command_id,
                id,
                message.message_id,
                "the session already runs a turn",
            )
            .await;
        }
        return Err(ApiError::Conflict(format!(
            "the session `{id}` already runs a turn; stop it first"
        )));
    }

    let context = TurnContext {
        session: session.clone(),
        principal,
        provider,
        bearer: bearer.map(|Extension(bearer)| bearer),
        registry: state.registry.clone(),
        gate: state.gate.clone(),
        events: state.events.clone(),
        limits: state.limits,
        live,
    };

    let turns = state.turns.clone();
    let store = state.store.clone();
    let session_id = session.id;
    let turn_id = message.message_id;
    tokio::spawn(async move {
        let outcome = run_turn(context, message, cancel).await;
        if let Some(command_id) = command_id {
            // the journal's bookkeeping: the turn's events are the truth,
            // the command row points at them for verbatim replay
            let recorded = match &outcome {
                Ok(outcome) => {
                    crate::ops::complete_message(
                        &store,
                        command_id,
                        session_id,
                        turn_id,
                        outcome.reason(),
                    )
                    .await
                }
                Err(error) => {
                    crate::ops::fail_message(
                        &store,
                        command_id,
                        session_id,
                        turn_id,
                        &error.to_string(),
                    )
                    .await
                }
            };
            if let Err(error) = recorded {
                aioverload_shared::tracing::error!(
                    error = %error,
                    %command_id,
                    "the message command's outcome could not be recorded"
                );
            }
        }
        turns.remove(session_id);
    });

    Ok(event_stream_response(receiver).await)
}

/// Stops the current turn as soon as it is safe.
#[utoipa::path(
    post,
    path = "/v0/sessions/{id}/stop",
    operation_id = "stop_turn",
    tag = "sessions",
    params(("id" = Uuid, Path, description = "The session id")),
    request_body = StopRequest,
    responses(
        (status = 200, description = "Whether a running turn was cancelled", body = StopResponse),
        (status = 404, description = "No session with this id", body = ErrorDto),
        (status = 409, description = "The stop command is executing elsewhere; retry", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "harness.sessions.stop",
            "access": "signed_in",
            "resource": {"kind": "HarnessSession", "selector": {"from": "path_param", "name": "id"}},
            // the session's owner (its creating principal) or an org-admin
            // (ADR-0012 — the owner arm resolves through the guard's
            // SessionAttributeResolver at decision time)
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn stop_turn(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<StopRequest>>,
) -> Result<Json<StopResponse>, ApiError> {
    let id = session_id(id)?;
    // the session must exist, so the stop is not a probe
    state
        .store
        .get_session(id)
        .await
        .map_err(match_store_error)?;
    // The journaled path (ADR-0016): a caller-supplied command id makes
    // the stop idempotent — a redelivery replays the recorded outcome,
    // and a crashed stop is taken over and re-run (re-stopping never
    // doubles an effect).
    let command_id = body.and_then(|Json(request)| request.command_id);
    if let Some(command_id) = command_id {
        return match crate::ops::stop_session(&state.store, &state.turns, id, command_id).await {
            Ok(outcome) => Ok(Json(StopResponse {
                stopped: outcome.into_inner(),
            })),
            Err(error) => Err(match_ops_error(error)),
        };
    }
    let stopped = state.turns.stop(id);
    Ok(Json(StopResponse { stopped }))
}

/// Streams or replays session events: the stored history first, then
/// the live turn's events when one runs; the stream closes when the
/// turn ends (or right after the replay when none does).
#[utoipa::path(
    get,
    path = "/v0/sessions/{id}/events",
    operation_id = "stream_events",
    tag = "sessions",
    params(("id" = Uuid, Path, description = "The session id")),
    responses(
        (status = 200, description = "The session's events, one JSON object per line (stored first, then live)", content_type = "application/x-ndjson"),
        (status = 404, description = "No session with this id", body = ErrorDto),
        (status = 403, description = "Denied by the guard", body = ErrorDto),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "harness.sessions.events",
            "access": "signed_in",
            "resource": {"kind": "HarnessSession", "selector": {"from": "path_param", "name": "id"}},
            // the session's owner (its creating principal) or an org-admin
            // (ADR-0012 — the owner arm resolves through the guard's
            // SessionAttributeResolver at decision time)
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
async fn stream_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = session_id(id)?;
    state
        .store
        .get_session(id)
        .await
        .map_err(match_store_error)?;

    // Subscribe before reading, so no event lands in the gap; the seq
    // dedupe keeps the two halves from doubling.
    let active = state.turns.active(id);
    let receiver = active.as_ref().map(|handle| handle.live.subscribe());
    let stored = state
        .store
        .list_events(id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut last_seq = 0u64;
    let mut lines = Vec::with_capacity(stored.len());
    for event in &stored {
        last_seq = event.data.seq();
        lines.push(Ok(event_line(event)));
    }

    let tail = match receiver {
        Some(receiver) => {
            let last = last_seq;
            futures::stream::unfold(receiver, move |mut receiver| async move {
                loop {
                    match receiver.recv().await {
                        Ok(event) => {
                            if event.data.seq() <= last {
                                continue;
                            }
                            let line = event_line(&event);
                            return Some((Ok::<Vec<u8>, std::io::Error>(line), receiver));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            })
            .boxed()
        }
        None => futures::stream::empty::<Result<Vec<u8>, std::io::Error>>().boxed(),
    };

    let replay = futures::stream::iter(lines);
    let body = replay.chain(tail);
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response())
}

/// One event as an NDJSON line.
fn event_line(event: &SessionEvent) -> Vec<u8> {
    let mut line = serde_json::to_vec(event).unwrap_or_default();
    line.push(b'\n');
    line
}

/// The NDJSON response for a replayed message: the turn's stored events,
/// in order — the same wire shape a fresh turn streams.
async fn event_replay_response(events: Vec<SessionEvent>) -> Response {
    let lines: Vec<Result<Vec<u8>, std::io::Error>> =
        events.iter().map(|event| Ok(event_line(event))).collect();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(futures::stream::iter(lines)),
    )
        .into_response()
}

/// The NDJSON response for a turn's live stream: the receiver's events
/// until the turn's sender closes.
async fn event_stream_response(
    receiver: tokio::sync::broadcast::Receiver<Arc<SessionEvent>>,
) -> Response {
    let body = futures::stream::unfold(receiver, move |mut receiver| async move {
        match receiver.recv().await {
            Ok(event) => {
                let line = event_line(&event);
                Some((Ok::<Vec<u8>, std::io::Error>(line), receiver))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                // a slow consumer skipped events — the stored history
                // holds them; keep streaming from here
                futures::future::ready(Some((Ok(Vec::new()), receiver))).await
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response()
}

/// Maps one store error to the API's shape: unknown sessions are `404`.
fn match_store_error(error: Box<dyn std::error::Error + Send + Sync>) -> ApiError {
    let message = error.to_string();
    if message.contains("no such session") {
        ApiError::NotFound(message)
    } else {
        ApiError::Internal(message)
    }
}

/// The principal as the tool gate sees it — the guard-verified caller.
#[must_use]
pub fn acting_principal(principal: &Principal) -> Principal {
    principal.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The error mapping: unknown sessions are `404`, invalid requests
    /// `400`, the rest `500`.
    #[test]
    fn store_errors_map_to_not_found() {
        assert!(matches!(
            match_store_error("no such session: 0000".into()),
            ApiError::NotFound(_)
        ));
        assert!(matches!(
            match_store_error("the database is on fire".into()),
            ApiError::Internal(_)
        ));
    }

    /// Session ids parse; malformed ones answer `404`.
    #[test]
    fn malformed_session_ids_are_not_found() {
        let parsed = session_id("not-a-uuid".into()).unwrap_err();
        assert!(matches!(parsed, ApiError::NotFound(_)));
        let ok = session_id(Uuid::now_v7().to_string()).unwrap();
        assert_eq!(ok.to_string().len(), 36);
    }

    /// The NDJSON line ends with a newline.
    #[test]
    fn event_lines_end_with_newlines() {
        let event = SessionEvent::new(crate::session::SessionEventData::Message(
            crate::session::UserMessage {
                session_id: Uuid::now_v7(),
                seq: 1,
                at: chrono::Utc::now(),
                message_id: Uuid::now_v7(),
                content: "hi".into(),
            },
        ));
        let line = event_line(&event);
        assert_eq!(line.last(), Some(&b'\n'));
        assert!(line.starts_with(b"{\"id\""));
    }
}
