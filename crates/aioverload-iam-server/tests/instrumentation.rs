//! The shared request scope over IAM's *real* router, with no database: a
//! request the guard refuses must still carry the `x-request-id` the
//! request-id middleware assigned, and its denial line must carry that id —
//! the proof the scope sits *outside* the guard, and that a denial is joinable
//! to the request it refused.
//!
//! Everything is assembled from committed and in-memory pieces: the route
//! contracts come from the crate's own OpenAPI document, the token authority is
//! ephemeral, the Cedar store is empty, and the pool can never connect. A
//! token-less request is decided before any store read, and a deny whose audit
//! cannot be written is still a deny (the guard fails closed on allows only).
//!
//! The lines are captured the way `aioverload-shared`'s own tests capture them:
//! a `production-json` subscriber scoped to a thread-local dispatch, writing
//! into an in-memory buffer — the global subscriber is never installed.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_iam::policy::PolicyStore;
use aioverload_iam::token::TokenAuthority;
use aioverload_iam_server::db::Store;
use aioverload_iam_server::state::{AppState, Config, ServerAudit};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

/// Everything this test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Appends every emitted byte to a shared buffer.
#[derive(Clone, Default)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl CaptureWriter {
    /// The captured output, parsed as one JSON object per line.
    fn lines(&self) -> Vec<serde_json::Value> {
        let buffer = self.0.lock().expect("capture buffer is never poisoned");
        let text = std::str::from_utf8(&buffer).expect("log output is UTF-8");
        text.lines()
            .map(|line| serde_json::from_str(line).expect("each line is one JSON object"))
            .collect()
    }
}

/// One writer handed out by [`CaptureWriter`] per emission.
struct CaptureGuard<'a>(&'a Arc<Mutex<Vec<u8>>>);

impl io::Write for CaptureGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut buffer = self.0.lock().expect("capture buffer is never poisoned");
        buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        CaptureGuard(&self.0)
    }
}

/// Runs `scenario` on a current-thread runtime inside a scoped, thread-local
/// `production-json` subscriber composed as `aioverload_shared::init` composes
/// it (correlation layer + flat formatter), returning its value and the
/// captured lines.
fn logged<T>(scenario: impl FnOnce(&tokio::runtime::Runtime) -> T) -> (T, Vec<serde_json::Value>) {
    let writer = CaptureWriter::default();
    let subscriber = tracing_subscriber::registry()
        .with(aioverload_shared::logging::CorrelationLayer::default())
        .with(
            tracing_subscriber::fmt::layer()
                .event_format(aioverload_shared::logging::ProductionJsonFormat::new(
                    "iam-service",
                ))
                .with_ansi(false)
                .with_writer(writer.clone()),
        );
    let dispatch = aioverload_shared::tracing::Dispatch::new(subscriber);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");
    let value =
        aioverload_shared::tracing::dispatcher::with_default(&dispatch, || scenario(&runtime));
    (value, writer.lines())
}

/// The state every case serves: a pool that cannot connect, an ephemeral token
/// authority, an empty policy store and a local-only audit sink.
fn state() -> TestResult<Arc<AppState>> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/iam")?;
    Ok(Arc::new(AppState::new(
        Config::default(),
        pool.clone(),
        Arc::new(TokenAuthority::generate()?),
        Arc::new(PolicyStore::new()),
        Arc::new(ServerAudit::new(Store::new(pool), None)),
        None,
    )))
}

/// Serves `app` on a loopback socket and drives one token-less
/// `GET /v0/principals`; returns the status, the echoed request id (absent when
/// nothing assigned one) and the body. The guard reads the origin address, so
/// the router is served with connect info.
async fn denied_get(
    app: axum::Router,
) -> TestResult<(reqwest::StatusCode, Option<String>, String)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });

    let response = reqwest::Client::new()
        .get(format!("http://{addr}/v0/principals"))
        .send()
        .await?;
    let status = response.status();
    let request_id = response
        .headers()
        .get("x-request-id")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    let body = response.text().await?;

    server.abort();
    Ok((status, request_id, body))
}

/// The single denial line among the captured lines, with the request it
/// refused. `None` when the guard logged none.
fn denial_line<'a>(lines: &'a [serde_json::Value], path: &str) -> Option<&'a serde_json::Value> {
    lines
        .iter()
        .find(|line| line["message"] == "the guard denied a request" && line["path"] == path)
}

/// The guarded IAM router — the very function `main` serves, so the request
/// scope is the shared one, applied outside the guard.
#[test]
fn the_denial_line_carries_the_request_it_refused() -> TestResult {
    let (result, lines) = logged(|runtime| {
        runtime.block_on(async {
            let app = aioverload_iam_server::router(state()?, false)?;
            denied_get(app).await
        })
    });
    let (status, request_id, body) = result?;

    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "the guard refuses the token-less request"
    );
    assert!(
        body.contains("\"error\""),
        "the guard's own error body answers: {body}"
    );
    let request_id = request_id.expect("a denied request still carries the request id");
    assert!(
        uuid::Uuid::parse_str(&request_id).is_ok(),
        "the shared scope assigned a UUIDv7: {request_id}"
    );

    let line = denial_line(&lines, "/v0/principals")
        .unwrap_or_else(|| panic!("the denial line must be captured: {lines:?}"));
    assert_eq!(line["level"], "WARN", "a denial is warn: {line}");
    assert_eq!(line["request_id"], request_id, "the line joins the request");
    assert_eq!(line["method"], "GET");
    assert_eq!(line["path"], "/v0/principals");
    assert_eq!(
        line["status"], "401 Unauthorized",
        "the status the caller saw, as `%status` renders it: {line}"
    );
    assert_eq!(
        line["reason"], "the request carries no Authorization header",
        "the reason the guard refused it: {line}"
    );

    Ok(())
}

/// The guard served *without* `instrument_requests`: nothing assigns an id, so
/// the denial line carries an empty one — `DenialContext::of` defaults instead
/// of unwrapping, and the denial itself is unchanged.
#[test]
fn a_guard_served_without_the_request_scope_still_denies() -> TestResult {
    let (result, lines) = logged(|runtime| {
        runtime.block_on(async {
            let state = state()?;
            let guard = aioverload_iam_server::build_guard(&state)?;
            // the guard layer alone, on the one route this case probes
            let app = axum::Router::new()
                .route(
                    "/v0/principals",
                    axum::routing::get(|| async { "the handler must never run" }),
                )
                .layer(axum::middleware::from_fn_with_state(
                    guard,
                    aioverload_iam::guard::guard_middleware,
                ));
            denied_get(app).await
        })
    });
    let (status, request_id, _) = result?;

    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "the guard denies with or without the request scope"
    );
    assert!(
        request_id.is_none(),
        "no scope, no request id on the response: {request_id:?}"
    );

    let line = denial_line(&lines, "/v0/principals")
        .unwrap_or_else(|| panic!("the denial line must be captured: {lines:?}"));
    assert_eq!(line["level"], "WARN");
    assert_eq!(
        line["request_id"], "",
        "an absent request id is empty, never a panic: {line}"
    );
    assert_eq!(line["method"], "GET");
    assert_eq!(line["path"], "/v0/principals");

    Ok(())
}
