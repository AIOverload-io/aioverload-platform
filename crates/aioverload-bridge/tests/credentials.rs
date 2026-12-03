//! The deployment credential against a fake iam honoring the contractual
//! chained exchange (ADR-0019 §4–§5): the client sends the `delegation_id`
//! with the API key, the token renews at half-life, a failed renewal keeps
//! the current token and recovers, and no secret ever reaches the logs.
//!
//! The fake iam is an in-process axum server honoring the exchange and
//! command-proofs contracts — including the `delegation_id` field of the
//! chained exchange, which the real iam honors once the iam lane publishes
//! (the live chained-exchange proof lands with that lane, not before; the
//! client is forward-compatible because today's iam ignores unknown
//! request fields). No Docker, no real iam here: the real-iam mechanics
//! are proven in `relay_d2.rs`.

mod common;

use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use aioverload_bridge::config::Secret;
use aioverload_bridge::credentials::{IamClient, TokenManager};
use aioverload_events::command::ProofMinter;
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

/// One exchange the fake iam saw.
#[derive(Clone, Debug)]
struct SeenExchange {
    /// The API key presented.
    api_key: String,
    /// The delegation id presented — the chained exchange's contractual
    /// field, asserted present on every call.
    delegation_id: Option<Uuid>,
}

/// The fake iam's shared state.
struct FakeIamState {
    /// Every exchange seen, in order.
    exchanges: Mutex<Vec<SeenExchange>>,
    /// Every proof mint seen (the bearer token, the subject).
    proofs: Mutex<Vec<(String, String)>>,
    /// When true, exchanges are refused (the renewal-failure knob).
    refuse: Mutex<bool>,
    /// The token lifetime the fake issues.
    token_ttl: Duration,
}

/// The fake iam: the exchange and command-proofs routes, honoring the
/// chained-exchange contract.
struct FakeIam {
    /// The base URL.
    base: String,
    /// The shared state.
    state: Arc<FakeIamState>,
    /// The serving task.
    task: tokio::task::JoinHandle<()>,
}

impl FakeIam {
    /// Boots the fake iam on an ephemeral port.
    async fn boot(token_ttl: Duration) -> TestResult<Self> {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        let state = Arc::new(FakeIamState {
            exchanges: Mutex::new(Vec::new()),
            proofs: Mutex::new(Vec::new()),
            refuse: Mutex::new(false),
            token_ttl,
        });

        async fn exchange(
            State(state): State<Arc<FakeIamState>>,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
            let api_key = body["api_key"].as_str().unwrap_or_default().to_string();
            let delegation_id = body["delegation_id"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok());
            if api_key.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "no api key" })),
                ));
            }
            if *state.refuse.lock().unwrap_or_else(|p| p.into_inner()) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "the delegation was revoked" })),
                ));
            }
            state
                .exchanges
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(SeenExchange {
                    api_key,
                    delegation_id,
                });
            Ok(Json(json!({
                "token": format!("v4.public.token-{}", Uuid::now_v7().simple()),
                "expires_at": chrono::Utc::now()
                    + chrono::Duration::from_std(state.token_ttl).expect("the ttl fits"),
                "principal_id": Uuid::now_v7(),
                "kind": "agent",
                "scopes": ["harness.sessions.message"],
            })))
        }

        async fn command_proofs(
            State(state): State<Arc<FakeIamState>>,
            headers: axum::http::HeaderMap,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
            let bearer = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_default()
                .to_string();
            let subject = body["subject"].as_str().unwrap_or_default().to_string();
            if bearer.is_empty() || subject.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "a bearer and a subject are required" })),
                ));
            }
            state
                .proofs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((bearer, subject));
            Ok(Json(json!({
                "proof": format!("v4.public.proof-{}", Uuid::now_v7().simple()),
                "token_id": Uuid::now_v7(),
                "expires_at": chrono::Utc::now() + chrono::Duration::seconds(30),
                "subject": body["subject"],
                "payload_hash": body["payload_hash"],
            })))
        }

        let app = Router::new()
            .route("/v0/tokens/exchange", post(exchange))
            .route("/v0/command-proofs", post(command_proofs))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(FakeIam {
            base: format!("http://{addr}"),
            state,
            task,
        })
    }

    /// How many exchanges the fake saw.
    fn exchange_count(&self) -> usize {
        self.state
            .exchanges
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Every exchange the fake saw.
    fn exchanges(&self) -> Vec<SeenExchange> {
        self.state
            .exchanges
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Every proof mint the fake saw.
    fn proofs(&self) -> Vec<(String, String)> {
        self.state
            .proofs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Starts or stops refusing exchanges.
    fn set_refuse(&self, refuse: bool) {
        *self.state.refuse.lock().unwrap_or_else(|p| p.into_inner()) = refuse;
    }
}

impl Drop for FakeIam {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The client sends the chained-exchange contract: the API key and the
/// `delegation_id`, on every exchange.
#[tokio::test]
async fn the_client_sends_the_chained_exchange_contract() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let delegation_id = Uuid::now_v7();
    let exchanged = client.exchange("aio_test_key", Some(delegation_id)).await?;
    assert!(!exchanged.token.is_empty());
    let seen = fake.exchanges();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].api_key, "aio_test_key");
    assert_eq!(
        seen[0].delegation_id,
        Some(delegation_id),
        "the client names the delegation — the chained exchange contract"
    );
    Ok(())
}

/// The token renews at half-life: with a two-second token, a second
/// exchange happens within a bounded wait, with the same key and the same
/// delegation id, and the manager's token rotates.
#[tokio::test]
async fn the_token_manager_renews_at_half_life() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(2)).await?;
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let delegation_id = Uuid::now_v7();
    let manager = TokenManager::boot(client, Secret::new("aio_test_key"), delegation_id).await?;
    let first_expiry = manager.expires_at();
    let renewal = manager.spawn_renewal();

    wait_for("the half-life renewal", Duration::from_secs(5), || {
        fake.exchange_count() >= 2
    })
    .await?;
    let seen = fake.exchanges();
    assert!(
        seen.iter()
            .all(|exchange| exchange.api_key == "aio_test_key"
                && exchange.delegation_id == Some(delegation_id)),
        "every exchange carries the same key and delegation: {seen:?}"
    );
    wait_for("the token rotation", Duration::from_secs(5), || {
        manager.expires_at() > first_expiry
    })
    .await?;

    // the proof mint rides the current (renewed) token
    let subject = aioverload_events::command::command_subject(
        "harness",
        aioverload_events::subject::Version::V0,
        "session",
        Uuid::now_v7().to_string(),
        "message",
    )?;
    let proof = manager.mint(&subject, &"ab".repeat(32)).await?;
    assert!(proof.starts_with("v4.public.proof-"));
    let proofs = fake.proofs();
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].1, subject.to_string());
    assert!(
        proofs[0].0.starts_with("v4.public.token-"),
        "the mint authenticates with a token, never the API key"
    );
    renewal.abort();
    Ok(())
}

/// A failed renewal keeps the current token and recovers when iam accepts
/// again — the revoked-delegation path dies honestly at the proof mint.
#[tokio::test]
async fn a_failed_renewal_keeps_the_current_token() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(2)).await?;
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = TokenManager::boot(client, Secret::new("aio_test_key"), Uuid::now_v7()).await?;
    let first_expiry = manager.expires_at();
    let renewal = manager.spawn_renewal();

    // iam starts refusing (the delegation was revoked)
    fake.set_refuse(true);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        manager.expires_at(),
        first_expiry,
        "a refused renewal keeps the current token"
    );

    // iam accepts again: the renewal recovers
    fake.set_refuse(false);
    wait_for("the recovered renewal", Duration::from_secs(8), || {
        manager.expires_at() > first_expiry
    })
    .await?;
    renewal.abort();
    Ok(())
}

/// The log capture of the secrets test: one global subscriber writing
/// into a shared buffer.
static LOG_BUFFER: Once = Once::new();
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Installs the global log-capturing subscriber once.
fn capture_logs() {
    LOG_BUFFER.call_once(|| {
        struct Writer;
        impl std::io::Write for Writer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                LOGS.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| Writer)
            .with_ansi(false)
            .finish();
        aioverload_shared::tracing::subscriber::set_global_default(subscriber)
            .expect("the test binary installs one subscriber");
    });
}

/// No secret ever reaches the logs: the API key, the tokens and the
/// proofs are absent from every line the credential flow emits.
#[tokio::test]
async fn no_secret_ever_reaches_the_logs() -> TestResult<()> {
    capture_logs();
    let api_key = "aio_01933b7e_topsecretkey";
    let fake = FakeIam::boot(Duration::from_secs(2)).await?;
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = TokenManager::boot(client, Secret::new(api_key), Uuid::now_v7()).await?;
    let renewal = manager.spawn_renewal();
    wait_for("the half-life renewal", Duration::from_secs(5), || {
        fake.exchange_count() >= 2
    })
    .await?;
    let subject = aioverload_events::command::command_subject(
        "harness",
        aioverload_events::subject::Version::V0,
        "session",
        Uuid::now_v7().to_string(),
        "message",
    )?;
    let proof = manager.mint(&subject, &"cd".repeat(32)).await?;
    renewal.abort();

    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap_or_else(|p| p.into_inner())).to_string();
    assert!(!logs.is_empty(), "the flow emitted logs to scan");
    assert!(!logs.contains(api_key), "the API key leaked in the logs");
    assert!(
        !logs.contains("v4.public.token-"),
        "a token leaked in the logs"
    );
    assert!(!logs.contains(&proof), "a proof leaked in the logs");
    // the renewal itself was logged (the flow ran), without the secrets
    assert!(
        logs.contains("renewed its token"),
        "the renewal was logged: {logs}"
    );
    Ok(())
}
