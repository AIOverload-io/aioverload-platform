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
    /// Every exchange *attempt*, refused ones included — the boot-retry
    /// tests count attempts, not only successes.
    attempts: Mutex<usize>,
    /// Every proof mint seen (the bearer token, the subject).
    proofs: Mutex<Vec<(String, String)>>,
    /// When set, exchanges are refused with this status (the
    /// renewal-failure and permanent-refusal knob).
    refuse: Mutex<Option<u16>>,
    /// Statuses answered to the next attempts, one per attempt, before the
    /// fake serves normally — the transient-startup knob (429, 5xx).
    script: Mutex<Vec<u16>>,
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        Self::serve(listener, token_ttl).await
    }

    /// Serves on a pre-bound std listener — the late-iam boot test holds
    /// the port (silently) before iam exists, then hands it over.
    async fn serve_on(listener: std::net::TcpListener, token_ttl: Duration) -> TestResult<Self> {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        Self::serve(listener, token_ttl).await
    }

    /// Serves the fake iam on a bound listener.
    async fn serve(listener: tokio::net::TcpListener, token_ttl: Duration) -> TestResult<Self> {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        let state = Arc::new(FakeIamState {
            exchanges: Mutex::new(Vec::new()),
            attempts: Mutex::new(0),
            proofs: Mutex::new(Vec::new()),
            refuse: Mutex::new(None),
            script: Mutex::new(Vec::new()),
            token_ttl,
        });

        async fn exchange(
            State(state): State<Arc<FakeIamState>>,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
            *state.attempts.lock().unwrap_or_else(|p| p.into_inner()) += 1;
            let scripted = {
                let mut script = state.script.lock().unwrap_or_else(|p| p.into_inner());
                if script.is_empty() {
                    None
                } else {
                    Some(script.remove(0))
                }
            };
            if let Some(status) = scripted {
                return Err((
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    Json(json!({ "error": "the stack is starting" })),
                ));
            }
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
            if let Some(status) = *state.refuse.lock().unwrap_or_else(|p| p.into_inner()) {
                return Err((
                    StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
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

    /// How many exchange attempts the fake saw, refused ones included.
    fn attempt_count(&self) -> usize {
        *self
            .state
            .attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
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

    /// Starts or stops refusing exchanges (403 — the revoked-delegation
    /// shape).
    fn set_refuse(&self, refuse: bool) {
        self.set_refuse_status(refuse.then_some(403));
    }

    /// Refuses every exchange with the given status until cleared.
    fn set_refuse_status(&self, status: Option<u16>) {
        *self.state.refuse.lock().unwrap_or_else(|p| p.into_inner()) = status;
    }

    /// Answers the next attempts with the given statuses, in order, before
    /// serving normally — the transient-startup shape (429, 5xx).
    fn push_script(&self, statuses: &[u16]) {
        self.state
            .script
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend_from_slice(statuses);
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

/// The boot exchange waits through a late iam: attempts time out while
/// nothing serves, then the pending boot succeeds once iam arrives — the
/// launcher deployment scenario no longer needs to restart the container.
#[tokio::test]
async fn the_boot_waits_through_a_late_iam() -> TestResult<()> {
    // Hold the port with a listener that never answers: the TCP handshake
    // completes (kernel backlog) but no response comes, so each exchange
    // attempt times out — the transient shape of "iam is not wired yet".
    let held = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = held.local_addr()?;
    let client = IamClient::new(
        &format!("http://{addr}"),
        Duration::from_millis(500),
        Duration::from_millis(200),
    )?;
    let delegation_id = Uuid::now_v7();
    let boot = tokio::spawn(TokenManager::boot_with_retry(
        client,
        Secret::new("aio_test_key"),
        delegation_id,
        60,
        Duration::from_millis(100),
    ));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !boot.is_finished(),
        "the boot keeps waiting while iam is silent"
    );

    // iam arrives on the held port: the pending boot succeeds.
    let fake = FakeIam::serve_on(held, Duration::from_secs(60)).await?;
    let manager = tokio::time::timeout(Duration::from_secs(15), boot)
        .await
        .expect("the boot outlives the retry budget")
        .expect("the boot task panicked")?;
    assert!(
        manager.expires_at() > chrono::Utc::now(),
        "a live token is in hand"
    );
    assert!(
        fake.attempt_count() >= 1,
        "the succeeding attempt reached iam"
    );
    Ok(())
}

/// A deterministic refusal — a wrong key, a revoked delegation — is never
/// retried: the boot fails at once, without burning the retry budget.
#[tokio::test]
async fn a_deterministic_refusal_is_never_retried() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    fake.set_refuse(true);
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let api_key = "aio_01933b7e_wrongkey";
    let start = std::time::Instant::now();
    let error = TokenManager::boot_with_retry(
        client,
        Secret::new(api_key),
        Uuid::now_v7(),
        5,
        Duration::from_millis(200),
    )
    .await
    .expect_err("a refused exchange fails the boot");
    let message = error.to_string();
    assert!(message.contains("refused"), "{message}");
    assert!(
        !message.contains(api_key),
        "the key must not leak: {message}"
    );
    assert_eq!(
        fake.attempt_count(),
        1,
        "a deterministic refusal is never retried"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "no retry delay happened: {:?}",
        start.elapsed()
    );
    Ok(())
}

/// Boot-retry exhaustion is bounded and honest: the error names the spent
/// budget, the delays really happened, and the key never leaks.
#[tokio::test]
async fn the_boot_retry_exhaustion_is_bounded_and_honest() -> TestResult<()> {
    // A port nothing listens on: every attempt is refused at connect.
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let client = IamClient::new(
        &format!("http://127.0.0.1:{port}"),
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let api_key = "aio_01933b7e_bootkey";
    let start = std::time::Instant::now();
    let error = TokenManager::boot_with_retry(
        client,
        Secret::new(api_key),
        Uuid::now_v7(),
        2,
        Duration::from_millis(150),
    )
    .await
    .expect_err("an unreachable iam exhausts the boot budget");
    let message = error.to_string();
    assert!(
        message.contains("after 2 retries"),
        "the exhaustion names the budget: {message}"
    );
    assert!(
        !message.contains(api_key),
        "the key must not leak: {message}"
    );
    assert!(
        start.elapsed() >= Duration::from_millis(300),
        "the two retry delays happened: {:?}",
        start.elapsed()
    );
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "the wait is bounded, never a hang: {:?}",
        start.elapsed()
    );
    Ok(())
}

/// A 5xx answer is the shape of a stack still starting: the boot retries
/// through it and succeeds once iam serves.
#[tokio::test]
async fn a_transient_5xx_is_retried_until_iam_serves() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    fake.push_script(&[500, 503]);
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = TokenManager::boot_with_retry(
        client,
        Secret::new("aio_test_key"),
        Uuid::now_v7(),
        5,
        Duration::from_millis(50),
    )
    .await?;
    assert!(
        manager.expires_at() > chrono::Utc::now(),
        "a live token is in hand"
    );
    assert_eq!(
        fake.attempt_count(),
        3,
        "two transient failures, then the success"
    );
    assert_eq!(fake.exchange_count(), 1, "one successful exchange");
    Ok(())
}

/// A 429 — iam rate-limiting while the stack settles — is transient too.
#[tokio::test]
async fn a_429_is_retried() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    fake.push_script(&[429]);
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = TokenManager::boot_with_retry(
        client,
        Secret::new("aio_test_key"),
        Uuid::now_v7(),
        5,
        Duration::from_millis(50),
    )
    .await?;
    assert!(
        manager.expires_at() > chrono::Utc::now(),
        "a live token is in hand"
    );
    assert_eq!(fake.attempt_count(), 2, "the 429, then the success");
    Ok(())
}

/// A permanent 4xx refusal (a wrong key answers 401) is never retried.
#[tokio::test]
async fn a_permanent_4xx_is_never_retried() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    fake.set_refuse_status(Some(401));
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let api_key = "aio_01933b7e_wrongkey";
    let error = TokenManager::boot_with_retry(
        client,
        Secret::new(api_key),
        Uuid::now_v7(),
        5,
        Duration::from_millis(200),
    )
    .await
    .expect_err("a 401 fails the boot");
    let message = error.to_string();
    assert!(message.contains("refused (401"), "{message}");
    assert!(
        !message.contains(api_key),
        "the key must not leak: {message}"
    );
    assert_eq!(
        fake.attempt_count(),
        1,
        "a permanent refusal is never retried"
    );
    Ok(())
}

/// A zero delay with retries is invalid — rejected by `boot_with_retry`
/// itself, before any attempt reaches iam.
#[tokio::test]
async fn a_zero_boot_delay_is_rejected_before_any_attempt() -> TestResult<()> {
    let fake = FakeIam::boot(Duration::from_secs(60)).await?;
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let error = TokenManager::boot_with_retry(
        client,
        Secret::new("aio_test_key"),
        Uuid::now_v7(),
        3,
        Duration::ZERO,
    )
    .await
    .expect_err("a zero delay with retries is invalid");
    assert!(
        error.to_string().contains("non-zero delay"),
        "the validation message: {error}"
    );
    assert_eq!(
        fake.attempt_count(),
        0,
        "the validation ran before any attempt"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The bus credential (ADR-0021): the possession-proof renewal loop over the
// events crate's shared in-memory AuthCredential.
// ---------------------------------------------------------------------------

use aioverload_bridge::credentials::BusCredentialManager;
use aioverload_events::bus::AuthCredential;
use futures::StreamExt;

/// One renewal the fake iam saw. The timestamp and signature are verified
/// at request time (the fake enforces the real contract); only the
/// presented JWT is kept for later assertions.
#[derive(Clone, Debug)]
struct SeenRenewal {
    /// The presented current JWT.
    jwt: String,
}

/// How the renewal fake mints the fresh JWT.
enum RenewMint {
    /// Real account-signed user JWTs from the operator custody.
    Real {
        /// The operator custody (the test holds the platform's keys).
        custody: Arc<aioverload_iam::operator::OperatorCustody>,
        /// The binding's owner.
        owner_id: Uuid,
        /// The binding's exact subjects.
        scope: aioverload_iam::nats_creds::NatsScope,
        /// The fresh JWT's lifetime.
        ttl: Duration,
    },
}

/// The renewal fake's shared state.
struct RenewFakeState {
    /// Every renewal seen, in order.
    renewals: Mutex<Vec<SeenRenewal>>,
    /// Every renewal *attempt*, refused ones included — the backoff tests
    /// count attempts, not only successes.
    attempts: Mutex<usize>,
    /// Refuse the next N renewal attempts (403), deterministically.
    refuse_next: Mutex<usize>,
    /// Refuse renewals (403 — the revoked/invalid shape) while now < t.
    refuse_until: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    /// The binding's stable user public key: the presented JWT must name it
    /// and the possession proof must verify against it — the fake enforces
    /// the real contract, so its 200 is the proof the bridge signed right.
    user_public_key: String,
    /// The fresh-JWT mint.
    mint: RenewMint,
}

/// The fake iam of the renewal route:
/// `POST /v0/deployment-credentials/:id/renew`, honoring the
/// possession-proof contract for real.
struct RenewFakeIam {
    /// The base URL.
    base: String,
    /// The shared state.
    state: Arc<RenewFakeState>,
    /// The serving task.
    task: tokio::task::JoinHandle<()>,
}

impl RenewFakeIam {
    /// Boots the fake on an ephemeral port.
    async fn boot(user_public_key: &str, mint: RenewMint) -> TestResult<Self> {
        use axum::extract::{Path, State};
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};

        let state = Arc::new(RenewFakeState {
            renewals: Mutex::new(Vec::new()),
            attempts: Mutex::new(0),
            refuse_next: Mutex::new(0),
            refuse_until: Mutex::new(None),
            user_public_key: user_public_key.to_string(),
            mint,
        });

        async fn renew(
            State(state): State<Arc<RenewFakeState>>,
            Path(id): Path<Uuid>,
            Json(body): Json<Value>,
        ) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
            let jwt = body["jwt"].as_str().unwrap_or_default().to_string();
            let timestamp = body["timestamp"].as_i64().unwrap_or_default();
            let signature = body["signature"].as_str().unwrap_or_default().to_string();
            *state.attempts.lock().unwrap_or_else(|p| p.into_inner()) += 1;
            {
                let mut refuse_next = state.refuse_next.lock().unwrap_or_else(|p| p.into_inner());
                if *refuse_next > 0 {
                    *refuse_next -= 1;
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(json!({ "error": "the possession proof is invalid or stale" })),
                    ));
                }
            }
            if let Some(until) = *state.refuse_until.lock().unwrap_or_else(|p| p.into_inner())
                && chrono::Utc::now() < until
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "the possession proof is invalid or stale" })),
                ));
            }
            // the real contract: the JWT names the binding's key, and the
            // proof verifies against it
            let names_key = aioverload_iam::nats_creds::decode_jwt_claims(&jwt)
                .ok()
                .and_then(|claims| claims["sub"].as_str().map(str::to_string))
                .is_some_and(|sub| sub == state.user_public_key);
            let proof_valid = aioverload_iam::nats_creds::verify_renewal_proof(
                &state.user_public_key,
                id,
                timestamp,
                &signature,
            )
            .is_ok();
            if !names_key || !proof_valid {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "the possession proof is invalid or stale" })),
                ));
            }
            state
                .renewals
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(SeenRenewal { jwt });
            let (jwt, expires_at) = match &state.mint {
                RenewMint::Real {
                    custody,
                    owner_id,
                    scope,
                    ttl,
                } => {
                    let minted = custody
                        .mint_deployment_user(
                            *owner_id,
                            aioverload_iam::nats_creds::UserIdentity::Public(
                                &state.user_public_key,
                            ),
                            scope,
                            *ttl,
                        )
                        .map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({ "error": e.to_string() })),
                            )
                        })?;
                    (minted.user_jwt, minted.expires_at)
                }
            };
            Ok(Json(json!({
                "jwt": jwt,
                "expires_at": expires_at,
                "user_public_key": state.user_public_key,
            })))
        }

        let app = Router::new()
            .route("/v0/deployment-credentials/{id}/renew", post(renew))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(RenewFakeIam {
            base: format!("http://{addr}"),
            state,
            task,
        })
    }

    /// Every renewal the fake saw.
    fn renewals(&self) -> Vec<SeenRenewal> {
        self.state
            .renewals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// How many renewal attempts the fake saw, refused ones included.
    fn attempt_count(&self) -> usize {
        *self
            .state
            .attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Refuses renewals until the given instant (the expired-JWT path: the
    /// cut lands first, the renewal after it must still work).
    fn refuse_until(&self, until: chrono::DateTime<chrono::Utc>) {
        *self
            .state
            .refuse_until
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(until);
    }

    /// Refuses the next N renewal attempts, deterministically.
    fn refuse_next(&self, count: usize) {
        *self
            .state
            .refuse_next
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = count;
    }
}

impl Drop for RenewFakeIam {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A provisioned test credential: the custody, the stable identity, the
/// initial JWT and its expiry.
struct TestDeploymentCredential {
    /// The operator custody (the test holds the platform's keys).
    custody: Arc<aioverload_iam::operator::OperatorCustody>,
    /// The binding's owner.
    owner_id: Uuid,
    /// The binding's exact subjects.
    scope: aioverload_iam::nats_creds::NatsScope,
    /// The stable user public key.
    user_public_key: String,
    /// The stable user seed.
    user_seed: String,
    /// The initial user JWT.
    user_jwt: String,
    /// When the initial JWT expires.
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Mints one deployment credential with the real operator custody — no
/// server involved; the mint is pure.
fn mint_test_credential(ttl: Duration) -> TestResult<TestDeploymentCredential> {
    let material = aioverload_iam::operator::generate_bootstrap()?;
    let custody = Arc::new(material.custody()?);
    let owner_id = Uuid::now_v7();
    let scope = aioverload_iam::nats_creds::NatsScope::empty()
        .publishing("bridge.v0.deployment.>.evt.>")
        .subscribing("bridge.v0.deployment.>.cmd.>");
    let minted = custody.mint_deployment_user(
        owner_id,
        aioverload_iam::nats_creds::UserIdentity::Fresh,
        &scope,
        ttl,
    )?;
    Ok(TestDeploymentCredential {
        custody,
        owner_id,
        scope,
        user_public_key: minted.user_public_key,
        user_seed: minted.user_seed.expect("a fresh mint carries the seed"),
        user_jwt: minted.user_jwt,
        expires_at: minted.expires_at,
    })
}

/// A renewal presents the current JWT and a possession proof the real
/// verifier accepts, and the next renewal presents the fresh JWT — the
/// manager tracks the rotated credential.
#[tokio::test]
async fn the_bus_credential_renews_with_a_possession_proof() -> TestResult<()> {
    let credential = mint_test_credential(Duration::from_secs(60))?;
    let fake = RenewFakeIam::boot(
        &credential.user_public_key,
        RenewMint::Real {
            custody: credential.custody.clone(),
            owner_id: credential.owner_id,
            scope: credential.scope.clone(),
            ttl: Duration::from_secs(3600),
        },
    )
    .await?;
    let slot = AuthCredential::new(credential.user_jwt.clone(), credential.user_seed.clone());
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = BusCredentialManager::new(
        client,
        Uuid::now_v7(),
        slot,
        Secret::new(credential.user_seed.clone()),
        &credential.user_jwt,
        credential.expires_at,
    );

    manager.renew_once().await?;
    let renewed_expiry = manager.expires_at();
    assert!(
        renewed_expiry > credential.expires_at,
        "the fresh JWT's later expiry replaces the schedule: {renewed_expiry} vs {}",
        credential.expires_at
    );
    let seen = fake.renewals();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].jwt, credential.user_jwt,
        "the first renewal presents the initial JWT"
    );

    // the second renewal presents the fresh JWT — the manager tracks the
    // rotated credential (the same update the shared slot received)
    manager.renew_once().await?;
    let seen = fake.renewals();
    assert_eq!(seen.len(), 2);
    assert_ne!(
        seen[1].jwt, credential.user_jwt,
        "the second renewal presents the renewed JWT, not the initial one"
    );
    Ok(())
}

/// A refused renewal keeps the current JWT and the loop retries after a
/// bounded backoff until iam serves again — the credential never rotates on
/// a failure.
#[tokio::test]
async fn a_refused_renewal_keeps_the_current_jwt_and_the_loop_retries() -> TestResult<()> {
    let credential = mint_test_credential(Duration::from_secs(4))?;
    let fake = RenewFakeIam::boot(
        &credential.user_public_key,
        RenewMint::Real {
            custody: credential.custody.clone(),
            owner_id: credential.owner_id,
            scope: credential.scope.clone(),
            ttl: Duration::from_secs(3600),
        },
    )
    .await?;
    // the first half-life renewal is refused deterministically; the loop
    // backs off and a later retry succeeds
    fake.refuse_next(1);
    let slot = AuthCredential::new(credential.user_jwt.clone(), credential.user_seed.clone());
    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = BusCredentialManager::new(
        client,
        Uuid::now_v7(),
        slot,
        Secret::new(credential.user_seed.clone()),
        &credential.user_jwt,
        credential.expires_at,
    );
    let renewal = manager.spawn_renewal();

    wait_for(
        "the retried renewal to succeed",
        Duration::from_secs(15),
        || !fake.renewals().is_empty() && manager.expires_at() > credential.expires_at,
    )
    .await?;
    let seen = fake.renewals();
    assert!(
        fake.attempt_count() >= 2,
        "the loop retried after the refusal: {} attempt(s)",
        fake.attempt_count()
    );
    assert!(
        seen.iter()
            .all(|renewal| renewal.jwt == credential.user_jwt),
        "the successful renewal presented the initial JWT — a refusal never rotated it"
    );
    renewal.abort();
    Ok(())
}

/// The real recovery: on an operator-mode server the expired JWT's
/// connection is cut by the server; the renewal loop — refused until after
/// the expiry, so the cut really lands — renews with the expired JWT
/// (expired-but-unrevoked may renew, ADR-0021 §4) and the same bus recovers
/// through the shared in-memory slot. No rebuild, nothing on disk.
#[tokio::test]
async fn the_bus_recovers_from_an_expired_disconnect_through_a_renewal() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut cleanup = Cleanup::new(docker.clone());

    let material = aioverload_iam::operator::generate_bootstrap()?;
    let custody = Arc::new(material.custody()?);
    let resolver_dir = "/tmp/nats-resolver";
    let nats = start_operator_nats(
        &docker,
        &format!("bridge-test-operator-{}", Uuid::now_v7().simple()),
        &material.render_server_config(resolver_dir),
        resolver_dir,
        &[(
            material.sys_account_public_key.clone(),
            material.sys_account_jwt.clone(),
        )],
    )
    .await?;
    cleanup.track(&nats.name);
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);

    // the platform account joins the resolver, as production provisioning
    // pushes it
    let account_jwt = custody.build_account_jwt(&std::collections::BTreeMap::new())?;
    aioverload_iam::operator::push_account_jwt(
        &nats_url,
        &custody,
        &account_jwt,
        3,
        Duration::from_millis(200),
    )
    .await?;

    // the deployment credential: six seconds of life
    let owner_id = Uuid::now_v7();
    let deployment_id = Uuid::now_v7();
    let scope = aioverload_iam::nats_creds::NatsScope::empty()
        .publishing("spike.v0.>")
        .subscribing("spike.v0.>");
    let minted = custody.mint_deployment_user(
        owner_id,
        aioverload_iam::nats_creds::UserIdentity::Fresh,
        &scope,
        Duration::from_secs(6),
    )?;
    let user_seed = minted
        .user_seed
        .clone()
        .expect("a fresh mint carries the seed");

    // the renewal fake refuses until two seconds past the initial expiry:
    // the server cuts the connection first, and the successful renewal
    // presents the expired JWT
    let fake = RenewFakeIam::boot(
        &minted.user_public_key,
        RenewMint::Real {
            custody: custody.clone(),
            owner_id,
            scope: scope.clone(),
            ttl: Duration::from_secs(3600),
        },
    )
    .await?;
    fake.refuse_until(minted.expires_at + chrono::Duration::seconds(2));

    let slot = AuthCredential::new(minted.user_jwt.clone(), user_seed.clone());
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(&nats_url).with_auth_credential(slot.clone()),
    )
    .await?;
    let filter = aioverload_events::subject::SubjectFilter::new("spike.v0.>")?;
    let mut events = bus.subscribe::<serde_json::Value>(&filter).await?;
    let subject = aioverload_events::subject::Subject::new(
        "spike",
        aioverload_events::subject::Version::V0,
        "ping",
    )?;
    bus.publish(
        &subject,
        &aioverload_events::EventEnvelope::new("test", serde_json::json!({ "n": 1 })),
    )
    .await?;
    tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("the pre-expiry publish arrives")
        .expect("the stream stays open")?;

    let client = IamClient::new(
        &fake.base,
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;
    let manager = BusCredentialManager::new(
        client,
        deployment_id,
        slot,
        Secret::new(user_seed),
        &minted.user_jwt,
        minted.expires_at,
    );
    let renewal = manager.spawn_renewal();

    // the server cuts the expired connection
    wait_for(
        "the server to close the expired connection",
        Duration::from_secs(20),
        || bus.connection_state() != async_nats::connection::State::Connected,
    )
    .await?;
    // the renewal with the expired JWT lands; the same bus recovers
    // through the renewed credential. The delivery proof must close two
    // gaps the single flush left open. One: `publish` is fire-and-forget
    // — the op is enqueued into the CURRENT connection's write buffer and
    // dies with it when the connection drops before the write (the
    // reconnect replaces the connection, buffer included). Two: a flush
    // is a client-side write barrier only — it completes when the write
    // buffer has been drained to the socket, so a flush can complete on a
    // replacement connection the publish never reached. The watertight
    // sequence, in the same 30 s budget: wait for Connected; flush — the
    // restored SUBs, enqueued by `handle_reconnect` before the loop reads
    // any later command, are placed on the socket; note the
    // server-assigned client id, which changes on every reconnect;
    // publish; flush again — the PUB is placed on the socket too; then
    // confirm the client id did not change: one unchanged id across both
    // barriers proves a SINGLE connection generation carried both writes,
    // and TCP ordering then makes the server read the SUB before the PUB.
    // The delivery itself is proven by the existing 10 s receive below. A
    // dropped connection, a changed id or a failed flush means the
    // publish may have died with its connection: recover and republish
    // inside the same budget. Once both barriers hold on one generation
    // the write order is proven — a miss after that is a real defect and
    // is not retried.
    let recovered_by = tokio::time::Instant::now() + Duration::from_secs(30);
    let received = loop {
        let remaining = recovered_by.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("the bus never proved a live recovered connection within 30s".into());
        }
        wait_for(
            "the bus to recover through the renewed credential",
            remaining,
            || bus.connection_state() == async_nats::connection::State::Connected,
        )
        .await?;
        if !tokio::time::timeout_at(recovered_by, bus.client().flush())
            .await
            .is_ok_and(|flushed| flushed.is_ok())
        {
            continue;
        }
        let generation = bus.client().try_server_info().map(|info| info.client_id);
        bus.publish(
            &subject,
            &aioverload_events::EventEnvelope::new("test", serde_json::json!({ "n": 2 })),
        )
        .await?;
        if !tokio::time::timeout_at(recovered_by, bus.client().flush())
            .await
            .is_ok_and(|flushed| flushed.is_ok())
        {
            continue;
        }
        if bus.client().try_server_info().map(|info| info.client_id) != generation {
            continue;
        }
        break tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("the post-recovery publish arrives")
            .expect("the stream survives the reconnect")?;
    };
    assert_eq!(received.envelope.payload["n"], 2);

    let seen = fake.renewals();
    assert!(
        seen.iter().any(|renewal| renewal.jwt == minted.user_jwt),
        "the successful renewal presented the expired initial JWT"
    );
    renewal.abort();
    Ok(())
}

/// The manager's Debug never prints the JWT or the seed.
#[test]
fn the_bus_credential_manager_debug_redacts_everything() {
    let credential = mint_test_credential(Duration::from_secs(60)).expect("the mint");
    let slot = AuthCredential::new(credential.user_jwt.clone(), credential.user_seed.clone());
    let client = IamClient::new(
        "http://127.0.0.1:8080",
        Duration::from_millis(100),
        Duration::from_millis(100),
    )
    .expect("the client builds");
    let manager = BusCredentialManager::new(
        client,
        Uuid::now_v7(),
        slot,
        Secret::new(credential.user_seed.clone()),
        &credential.user_jwt,
        credential.expires_at,
    );
    let rendered = format!("{manager:?}");
    assert!(!rendered.contains(&credential.user_jwt), "{rendered}");
    assert!(!rendered.contains(&credential.user_seed), "{rendered}");
    assert!(rendered.contains("***"), "the redaction marker shows");
}
