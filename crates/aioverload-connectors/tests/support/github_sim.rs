//! The simulated GitHub of the connector acceptance (ADR-0022, ADR-0023):
//! an in-process HTTP server speaking the slice of the GitHub API the
//! connector uses — the installation-token mint with real RS256 JWT
//! verification against the test key (with claim assertions), the comment
//! list (newest-first, paginated) and the comment create, with scriptable
//! TTL, 429/`retry-after`, 403+`x-ratelimit-*`, 500 and a gate for parking
//! a POST mid-flight. Everything the connector sends is recorded so the
//! tests can count calls and prove the token arrived here — and nowhere it
//! must not be. The vendor API is the only doubled external service.
//!
//! The RSA keypair is a committed TEST-ONLY fixture (`sim_app_key.pem` /
//! `sim_app_pub.pem`), never a real credential.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_shared::SharedResult;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};

/// The test-only App private key (PEM), committed as a fixture.
pub const SIM_APP_KEY_PEM: &str = include_str!("sim_app_key.pem");
/// The test-only App public key (PEM), committed as a fixture.
pub const SIM_APP_PUBLIC_PEM: &str = include_str!("sim_app_pub.pem");
/// The App client id the sim expects as the JWT `iss`.
pub const SIM_APP_ID: &str = "aioverload-sim-app";

/// One recorded comment.
#[derive(Debug, Clone)]
pub struct SimComment {
    /// The comment id.
    pub id: u64,
    /// The body.
    pub body: String,
}

/// A one-shot scripted response for the next comment POST.
#[derive(Debug, Clone)]
pub enum Scripted {
    /// Answer this status with these headers, then fall back to normal.
    Status(u16, Vec<(String, String)>),
}

/// The sim's shared state.
pub struct SimState {
    /// The JWT verification key (the test public key).
    decoding_key: jsonwebtoken::DecodingKey,
    /// The scriptable installation-token TTL.
    pub token_ttl: Mutex<Duration>,
    /// The installations the mint accepts.
    pub installations: Mutex<Vec<u64>>,
    /// The comment store: (repository, issue) → comments, oldest first.
    comments: Mutex<HashMap<(String, u64), Vec<SimComment>>>,
    /// Every `access_tokens` call's installation id, in order.
    pub token_mints: Mutex<Vec<u64>>,
    /// Every comment POST's (repository, issue), in order.
    pub comment_posts: Mutex<Vec<(String, u64)>>,
    /// The Authorization headers the API received (the token arrived here).
    pub received_auth: Mutex<Vec<String>>,
    /// The JWT claim assertions failures, if any.
    pub jwt_failures: Mutex<Vec<String>>,
    /// The one-shot scripted response of the next comment POST.
    scripted: Mutex<Option<Scripted>>,
    /// When set, the next comment POST parks on this notify.
    gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// The next comment id.
    next_comment_id: Mutex<u64>,
    /// The next token sequence.
    next_token: Mutex<u64>,
}

impl SimState {
    /// Every recorded comment of one issue, oldest first.
    pub fn comments_of(&self, repository: &str, issue: u64) -> Vec<SimComment> {
        self.comments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&(repository.to_string(), issue))
            .cloned()
            .unwrap_or_default()
    }

    /// Scripts the next comment POST's response.
    pub fn script_next_post(&self, scripted: Scripted) {
        *self
            .scripted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(scripted);
    }

    /// Gates the next comment POST: it parks until [`GithubSim::release`].
    pub fn gate_next_post(&self) {
        *self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Arc::new(tokio::sync::Notify::new()));
    }
}

/// The simulated GitHub server.
pub struct GithubSim {
    /// The base URL.
    pub base: String,
    /// The shared state.
    pub state: Arc<SimState>,
    /// The serve task.
    _task: tokio::task::JoinHandle<()>,
}

impl GithubSim {
    /// Spawns the sim on a free loopback port.
    pub async fn spawn() -> SharedResult<Self> {
        let decoding_key = jsonwebtoken::DecodingKey::from_rsa_pem(SIM_APP_PUBLIC_PEM.as_bytes())
            .map_err(|e| format!("the sim public key does not parse: {e}"))?;
        let state = Arc::new(SimState {
            decoding_key,
            token_ttl: Mutex::new(Duration::from_secs(3600)),
            installations: Mutex::new(Vec::new()),
            comments: Mutex::new(HashMap::new()),
            token_mints: Mutex::new(Vec::new()),
            comment_posts: Mutex::new(Vec::new()),
            received_auth: Mutex::new(Vec::new()),
            jwt_failures: Mutex::new(Vec::new()),
            scripted: Mutex::new(None),
            gate: Mutex::new(None),
            next_comment_id: Mutex::new(1000),
            next_token: Mutex::new(0),
        });
        let router = axum::Router::new()
            .route("/app/installations/{id}/access_tokens", post(mint_token))
            .route(
                "/repos/{owner}/{repo}/issues/{issue}/comments",
                axum::routing::get(list_comments).post(create_comment),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Ok(GithubSim {
            base: format!("http://{addr}"),
            state,
            _task: task,
        })
    }

    /// Releases a gated comment POST.
    pub fn release(&self) {
        if let Some(notify) = self
            .state
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }
}

/// Records the Authorization header (the token arrived at the sim).
fn record_auth(state: &SimState, headers: &HeaderMap) {
    if let Some(auth) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    {
        state
            .received_auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(auth.to_string());
    }
}

/// `POST /app/installations/{id}/access_tokens`: verifies the App JWT (RS256
/// against the test key) and asserts the documented claims.
async fn mint_token(
    State(state): State<Arc<SimState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let Some(jwt) = auth.strip_prefix("Bearer ") else {
        return (StatusCode::UNAUTHORIZED, "a bearer JWT is required").into_response();
    };
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_exp = false; // the claims are asserted by hand below
    let claims = match jsonwebtoken::decode::<Value>(jwt, &state.decoding_key, &validation) {
        Ok(token) => token.claims,
        Err(error) => {
            state
                .jwt_failures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(format!("the App JWT does not verify: {error}"));
            return (StatusCode::UNAUTHORIZED, "the App JWT does not verify").into_response();
        }
    };
    let now = chrono::Utc::now().timestamp();
    let mut failures = Vec::new();
    if claims["iss"].as_str() != Some(SIM_APP_ID) {
        failures.push(format!(
            "the JWT iss is {}, not {SIM_APP_ID}",
            claims["iss"]
        ));
    }
    let iat = claims["iat"].as_i64().unwrap_or(i64::MAX);
    let exp = claims["exp"].as_i64().unwrap_or(i64::MIN);
    if iat > now {
        failures.push(format!("the JWT iat {iat} is not in the past"));
    }
    if exp <= now {
        failures.push(format!("the JWT exp {exp} is not in the future"));
    }
    if exp - iat > 660 {
        failures.push(format!(
            "the JWT lifetime {}s exceeds 10 minutes + skew",
            exp - iat
        ));
    }
    if !failures.is_empty() {
        state
            .jwt_failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(failures);
        return (StatusCode::UNAUTHORIZED, "the App JWT claims are wrong").into_response();
    }
    if !state
        .installations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&id)
    {
        return (StatusCode::NOT_FOUND, "unknown installation").into_response();
    }
    state
        .token_mints
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(id);
    let mut sequence = state
        .next_token
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *sequence += 1;
    let ttl = *state
        .token_ttl
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let expires_at = chrono::Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default();
    axum::Json(json!({
        "token": format!("ghs_sim_{sequence}"),
        "expires_at": expires_at.to_rfc3339(),
    }))
    .into_response()
}

/// `GET /repos/{owner}/{repo}/issues/{issue}/comments`: newest-first,
/// `per_page`/`page` pagination.
async fn list_comments(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, issue)): Path<(String, String, u64)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    let per_page: usize = query
        .get("per_page")
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(30);
    let page: usize = query
        .get("page")
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(1);
    let newest_first = query.get("direction").map(String::as_str) == Some("desc");
    let comments = state.comments_of(&repository, issue);
    let mut ordered: Vec<&SimComment> = comments.iter().collect();
    if newest_first {
        ordered.reverse();
    }
    let start = (page.saturating_sub(1)) * per_page;
    let slice: Vec<Value> = ordered
        .into_iter()
        .skip(start)
        .take(per_page)
        .map(|comment| {
            json!({
                "id": comment.id,
                "body": comment.body,
                "html_url": format!("https://sim.invalid/{repository}/issues/{issue}#issuecomment-{}", comment.id),
            })
        })
        .collect();
    axum::Json(slice).into_response()
}

/// `POST /repos/{owner}/{repo}/issues/{issue}/comments`: honors the
/// one-shot script and the gate, else creates the comment.
async fn create_comment(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, issue)): Path<(String, String, u64)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    state
        .comment_posts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((repository.clone(), issue));
    if let Some(scripted) = state
        .scripted
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        match scripted {
            Scripted::Status(status, headers) => {
                let mut response = (
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    "scripted",
                )
                    .into_response();
                for (name, value) in headers {
                    if let (Ok(name), Ok(value)) = (
                        name.parse::<axum::http::header::HeaderName>(),
                        value.parse::<axum::http::header::HeaderValue>(),
                    ) {
                        response.headers_mut().insert(name, value);
                    }
                }
                return response;
            }
        }
    }
    let Some(text) = body["body"].as_str() else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "a body is required").into_response();
    };
    let id = {
        let mut next = state
            .next_comment_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *next += 1;
        *next
    };
    // the comment lands before the gate: a connector killed while the
    // response is parked crashed between the POST and the journal complete
    state
        .comments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry((repository.clone(), issue))
        .or_default()
        .push(SimComment {
            id,
            body: text.to_string(),
        });
    let gate = state
        .gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(gate) = gate {
        gate.notified().await;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "id": id,
            "body": text,
            "html_url": format!("https://sim.invalid/{repository}/issues/{issue}#issuecomment-{id}"),
        })),
    )
        .into_response()
}

/// A `labeled` issues delivery payload.
pub fn labeled_delivery(
    installation_id: u64,
    repository_id: u64,
    repository: &str,
    issue_number: u64,
    label: &str,
) -> Value {
    json!({
        "action": "labeled",
        "installation": { "id": installation_id },
        "repository": { "id": repository_id, "full_name": repository },
        "label": { "name": label },
        "issue": {
            "number": issue_number,
            "title": "The flaky test",
            "body": "It fails one run in five.",
            "html_url": format!("https://sim.invalid/{repository}/issues/{issue_number}"),
        },
    })
}

/// Sends one signed webhook delivery to the connector ingress.
pub async fn deliver(
    ingress_base: &str,
    secret: &str,
    delivery_id: &str,
    event: &str,
    payload: &Value,
) -> SharedResult<(StatusCode, String)> {
    let body = serde_json::to_vec(payload)?;
    let response = reqwest::Client::new()
        .post(format!("{ingress_base}/webhooks/github"))
        .header("x-github-delivery", delivery_id)
        .header("x-github-event", event)
        .header(
            "x-hub-signature-256",
            aioverload_connectors::ingress::sign_hmac_sha256(secret, &body),
        )
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    Ok((status, text))
}
