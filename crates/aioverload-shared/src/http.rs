//! The common axum bootstrap for AiOverload services: versioned route groups,
//! the OpenAPI document mount, request-id propagation, tracing and metrics
//! middleware, and graceful shutdown — one HTTP setup instead of five, so no
//! service ever grows its own. Enable with the `http` cargo feature (off by
//! default).
//!
//! The router handed to [`bootstrap`] must already carry the service's IAM
//! guard layer (aioverload-iam): every route declares its action/resource
//! contract and the guard denies by default. The OpenAPI document mounted by
//! [`ServiceBootstrap::openapi`] is the one public route — each service's
//! committed contract, outside the guard. Version groups follow the org's
//! contract rule: `/v0` is unstable; a surface graduating to `/v1` serves both
//! groups until consumers have migrated, then drops `/v0` in a release of its
//! own.
//!
//! Telemetry ordering: call [`crate::init`] before [`serve`]. The middleware
//! binds its metric instruments against the global meter on the first request
//! it sees, once for the process lifetime — a request served before `init`
//! pins the no-op meter and its metrics never exist, and its spans go nowhere
//! for lack of a subscriber.

use std::future::{Future, IntoFuture};
use std::sync::OnceLock;
use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use opentelemetry::KeyValue;
use tracing::Instrument;

use crate::SharedResult;

/// The request id assigned to a request: the incoming `x-request-id` header
/// when it carries a usable value, a fresh UUIDv7 otherwise. Extract it from
/// request extensions to correlate handler logs, or read the echoed response
/// header on the calling side.
#[derive(Debug, Clone)]
pub struct RequestId(String);

impl RequestId {
    /// The request id as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An API version segment for route groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiVersion {
    /// The unstable surface: breaking changes allowed.
    V0,
    /// The graduated surface: frozen; breaking it requires a new version
    /// served alongside.
    V1,
}

impl ApiVersion {
    /// The path segment this version mounts under: `"v0"` or `"v1"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V0 => "v0",
            Self::V1 => "v1",
        }
    }
}

/// Start bootstrapping `service`'s serving stack. The router must be fully
/// assembled: state applied (`.with_state(...)`), IAM guard layered, every
/// route carrying its action/resource contract. Mounted under `/v0` unless
/// [`ServiceBootstrap::versions`] says otherwise.
pub fn bootstrap(service: axum::Router) -> ServiceBootstrap {
    ServiceBootstrap {
        service,
        versions: vec![ApiVersion::V0],
        openapi: None,
    }
}

/// The bootstrapped serving stack under construction: the service router,
/// which version groups mount it, and whether the OpenAPI document is served.
///
/// # Examples
///
/// ```
/// use aioverload_shared::http::{self, ApiVersion};
/// use axum::routing::get;
/// # fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
/// let service = axum::Router::new().route("/ping", get(|| async { "pong" }));
/// // serve both groups while consumers migrate off v0
/// http::bootstrap(service)
///     .versions([ApiVersion::V0, ApiVersion::V1])
///     .openapi("{\"openapi\": \"3.1.0\"}".to_string())
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ServiceBootstrap {
    service: axum::Router,
    versions: Vec<ApiVersion>,
    openapi: Option<String>,
}

impl ServiceBootstrap {
    /// Mount the service under exactly these version groups, replacing any
    /// previous choice (the default is `/v0` alone); duplicates collapse.
    pub fn versions(mut self, versions: impl IntoIterator<Item = ApiVersion>) -> Self {
        let mut seen: Vec<ApiVersion> = Vec::new();
        for version in versions {
            if !seen.contains(&version) {
                seen.push(version);
            }
        }
        self.versions = seen;
        self
    }

    /// Serve the service's OpenAPI document at `GET /openapi.json` — its
    /// committed contract (generate the JSON in the service with utoipa, pass
    /// `OpenApi::to_json()` here). The route is public: it sits outside the
    /// guard layered inside the service router.
    pub fn openapi(mut self, document: String) -> Self {
        self.openapi = Some(document);
        self
    }

    /// Assemble the bootstrapped router: the service nested under each version
    /// group, the OpenAPI document at the root, and the request-id and
    /// observability middleware around all of it. Serve it with [`serve`].
    ///
    /// # Errors
    ///
    /// Returns an error when no version group is configured — an API that
    /// answers on no version is a wiring mistake, not a state to serve.
    pub fn build(self) -> SharedResult<axum::Router> {
        if self.versions.is_empty() {
            return Err("no API version group configured: mount at least ApiVersion::V0".into());
        }

        let mut api = axum::Router::new();
        for version in &self.versions {
            api = api.nest(&format!("/{}", version.as_str()), self.service.clone());
        }
        if let Some(document) = self.openapi {
            // explicit content type: a bare String body would be text/plain
            api = api.route(
                "/openapi.json",
                get(move || {
                    let document = document.clone();
                    async move {
                        (
                            [(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("application/json"),
                            )],
                            document,
                        )
                            .into_response()
                    }
                }),
            );
        }

        // added inner first, outer last: the request-id middleware runs before
        // the observability middleware, so the request span carries the id
        Ok(api
            .layer(middleware::from_fn(observability_middleware))
            .layer(middleware::from_fn(request_id_middleware)))
    }
}

/// The `x-request-id` header carried in both directions.
const REQUEST_ID_HEADER: header::HeaderName = header::HeaderName::from_static("x-request-id");

/// Longest incoming request id honored: longer values are replaced, bounding
/// what gets echoed and logged.
const MAX_INCOMING_REQUEST_ID: usize = 128;

/// Assign the request id: honor a usable incoming `x-request-id`, generate a
/// UUIDv7 otherwise; expose it as [`RequestId`] in the request extensions and
/// echo it on the response.
async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let id = incoming_request_id(req.headers()).unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut response = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

/// The incoming request id when it can be honored as-is: non-empty, bounded,
/// and round-trippable as a header value.
fn incoming_request_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(REQUEST_ID_HEADER)?.to_str().ok()?;
    if raw.is_empty() || raw.len() > MAX_INCOMING_REQUEST_ID {
        return None;
    }
    // only honor ids that round-trip as header values, so the echo cannot fail
    HeaderValue::from_str(raw).ok()?;
    Some(raw.to_string())
}

/// The request-scoped instruments, built once — on the first request —
/// against whatever the global meter is at that moment, and never re-bound:
/// a first request before [`crate::init`] pins the no-op meter for the rest
/// of the process (see the module's telemetry-ordering note). Real
/// instruments appear only when `init` ran first; either way the middleware
/// never branches on telemetry being configured.
struct Instruments {
    requests: opentelemetry::metrics::Counter<u64>,
    duration: opentelemetry::metrics::Histogram<f64>,
}

static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();

fn instruments() -> &'static Instruments {
    INSTRUMENTS.get_or_init(|| {
        let meter = opentelemetry::global::meter("aioverload-http");
        Instruments {
            requests: meter.u64_counter("http.server.request.count").build(),
            duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("ms")
                .build(),
        }
    })
}

/// Route label for requests that matched no route — a fixed label, so
/// unmatched paths cannot explode metric cardinality.
const UNMATCHED_ROUTE: &str = "unmatched";

/// Observe every request: a `http.request` span (method, path, request id,
/// then status and duration once known) and, through the global meter, a
/// request counter and a duration histogram labeled by method, route and
/// status. The route label is the matched path template (e.g.
/// `/v0/principals/{id}`); the version prefix keeps the groups distinct while
/// a migration runs.
async fn observability_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|id| id.as_str().to_owned())
        .unwrap_or_default();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| UNMATCHED_ROUTE.to_owned());

    let span = tracing::info_span!(
        "http.request",
        method = %method,
        path = %path,
        request_id = %request_id,
        status = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );
    let started = Instant::now();
    let response = next.run(req).instrument(span.clone()).await;

    let status = response.status().as_u16();
    span.record("status", i64::from(status));
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    span.record("duration_ms", duration_ms);

    let attributes = [
        KeyValue::new("http.request.method", method),
        KeyValue::new("http.route", route),
        KeyValue::new("http.response.status_code", i64::from(status)),
    ];
    let instruments = instruments();
    instruments.requests.add(1, &attributes);
    instruments.duration.record(duration_ms, &attributes);

    response
}

/// Serve the bootstrapped router on `listener` until `shutdown` resolves, then
/// drain: stop accepting and let every in-flight request finish — however
/// long that takes; the drain has no timeout of its own. The escape hatch is
/// a second signal: once the drain has begun, the next ctrl-c (SIGINT) or
/// SIGTERM force-stops the server — `serve` returns `Ok` immediately and the
/// listener closes. In-flight connections are abandoned, not dropped: their
/// connection tasks are orphaned on the runtime and the sockets close only at
/// process exit, so a re-serve loop after a force-stop would accumulate hung
/// connections — exit the process instead. Handlers get
/// `ConnectInfo<SocketAddr>` for their remote-address needs (the IAM guard's
/// rate limiter uses it).
///
/// # Errors
///
/// Returns an error when the server itself fails (e.g. the listener errors
/// mid-serve).
pub async fn serve(
    listener: tokio::net::TcpListener,
    service: axum::Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> SharedResult<()> {
    // observing when the drain begins lets the force-stop listen only for the
    // SECOND signal — a listener installed from the start would also see the
    // first one and abort the drain before it began
    let draining = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown = {
        let draining = std::sync::Arc::clone(&draining);
        async move {
            shutdown.await;
            draining.notify_one();
        }
    };
    let server = axum::serve(
        listener,
        service.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    // WithGracefulShutdown implements IntoFuture, not Future; select needs the latter
    .into_future();
    tokio::pin!(server);

    let force_stop = async {
        draining.notified().await;
        shutdown_signal().await;
    };

    tokio::select! {
        result = &mut server => result.map_err(|error| format!("the HTTP server failed: {error}").into()),
        // dropping `server` closes the listener and aborts the drain
        () = force_stop => Ok(()),
    }
}

/// Resolves on ctrl-c (SIGINT) or, on unix, SIGTERM — the standard service
/// shutdown signal, and the force stop once a drain is under way: [`serve`]
/// listens for the next one from the moment the drain begins.
///
/// The OS handlers tokio installs are never unregistered, so a signal that
/// arrives while nothing listens for it is swallowed rather than fatal — which
/// is why the second-signal force stop listens explicitly instead of relying
/// on the default disposition. A failure to install a handler is logged and
/// the future still resolves (on the remaining signal) — a service must stay
/// killable.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(sigterm) => sigterm,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "installing the SIGTERM handler failed; ctrl-c remains"
                );
                tokio::signal::ctrl_c().await.ok();
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::Request as HttpRequest;
    use axum::http::StatusCode;
    use tower::ServiceExt;

    async fn thing() -> &'static str {
        "thing"
    }

    /// A minimal guarded-shaped service: one plain route plus one that
    /// extracts the assigned request id.
    fn service() -> axum::Router {
        async fn echo_id(Extension(id): Extension<RequestId>) -> String {
            id.as_str().to_owned()
        }
        axum::Router::new()
            .route("/thing", get(thing))
            .route("/echo", get(echo_id))
    }

    /// GET `path` through the app, returning status, the response's
    /// `x-request-id` header, and the body.
    async fn request(
        app: axum::Router,
        path: &str,
        request_id: Option<&str>,
    ) -> (StatusCode, Option<String>, String) {
        let mut builder = HttpRequest::builder().uri(path);
        if let Some(id) = request_id {
            builder = builder.header("x-request-id", id);
        }
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let echoed = response
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, echoed, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn mounted_under_v0_by_default() {
        let app = bootstrap(service()).build().unwrap();
        let (status, _, _) = request(app, "/v0/thing", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn v1_absent_by_default() {
        let app = bootstrap(service()).build().unwrap();
        let (status, _, _) = request(app, "/v1/thing", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn graduating_serves_both_versions() {
        let app = bootstrap(service())
            .versions([ApiVersion::V0, ApiVersion::V1])
            .build()
            .unwrap();
        for path in ["/v0/thing", "/v1/thing"] {
            let (status, _, _) = request(app.clone(), path, None).await;
            assert_eq!(status, StatusCode::OK, "{path} must be served");
        }
    }

    #[tokio::test]
    async fn versions_replace_the_default() {
        let app = bootstrap(service())
            .versions([ApiVersion::V1])
            .build()
            .unwrap();
        let (status, _, _) = request(app.clone(), "/v0/thing", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "v0 must be replaced");
        let (status, _, _) = request(app, "/v1/thing", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn duplicate_versions_collapse() {
        // a duplicate would panic on the second nest with the same prefix
        let app = bootstrap(service())
            .versions([ApiVersion::V0, ApiVersion::V0])
            .build()
            .unwrap();
        let (status, _, _) = request(app, "/v0/thing", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn empty_versions_is_an_error() {
        let error = bootstrap(service()).versions([]).build().unwrap_err();
        assert!(
            error.to_string().contains("version"),
            "the error should say what is missing: {error}"
        );
    }

    #[tokio::test]
    async fn request_id_propagates_through_handler_and_response() {
        let app = bootstrap(service()).build().unwrap();
        let (status, echoed, body) = request(app, "/v0/echo", Some("trace-me-42")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            echoed.as_deref(),
            Some("trace-me-42"),
            "echoed on the response"
        );
        assert_eq!(body, "trace-me-42", "visible to the handler via extensions");
    }

    #[tokio::test]
    async fn request_id_generated_when_absent() {
        let app = bootstrap(service()).build().unwrap();
        let (status, echoed, body) = request(app, "/v0/echo", None).await;
        assert_eq!(status, StatusCode::OK);
        let id = echoed.expect("a request id must be assigned");
        assert_eq!(body, id, "handler and response share the id");
        assert!(
            uuid::Uuid::parse_str(&id).is_ok(),
            "generated ids are UUIDv7: {id}"
        );
    }

    #[tokio::test]
    async fn oversized_request_id_replaced() {
        let app = bootstrap(service()).build().unwrap();
        let oversized = "x".repeat(MAX_INCOMING_REQUEST_ID + 1);
        let (_, echoed, _) = request(app, "/v0/echo", Some(&oversized)).await;
        let id = echoed.expect("a request id must be assigned");
        assert_ne!(id, oversized, "oversized ids are not echoed");
        assert!(uuid::Uuid::parse_str(&id).is_ok());
    }

    /// Pins the boundary: exactly 128 characters is the last honored length
    /// (129 and above are replaced by a generated id).
    #[tokio::test]
    async fn boundary_length_request_id_honored() {
        let id = "a".repeat(MAX_INCOMING_REQUEST_ID);
        let app = bootstrap(service()).build().unwrap();
        let (status, echoed, body) = request(app, "/v0/echo", Some(&id)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(echoed.as_deref(), Some(id.as_str()), "128 chars is honored");
        assert_eq!(body, id, "the handler sees the same id");
    }

    #[tokio::test]
    async fn openapi_mounted_when_provided() {
        let document = "{\"openapi\": \"3.1.0\", \"info\": {\"title\": \"svc\"}}";
        let app = bootstrap(service())
            .openapi(document.to_string())
            .build()
            .unwrap();
        let (status, _, body) = request(app.clone(), "/openapi.json", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, document);
        // and it stays outside the version groups
        let (status, _, _) = request(app, "/v0/openapi.json", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn openapi_absent_without_document() {
        let app = bootstrap(service()).build().unwrap();
        let (status, _, _) = request(app, "/openapi.json", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The route pins `application/json` explicitly — axum's default for a
    /// String body would be `text/plain`.
    #[tokio::test]
    async fn openapi_route_pins_the_json_content_type() {
        let app = bootstrap(service())
            .openapi("{\"openapi\": \"3.1.0\"}".to_string())
            .build()
            .unwrap();
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-type"].to_str().unwrap(),
            "application/json"
        );
    }

    #[tokio::test]
    async fn unmatched_routes_still_get_a_request_id() {
        let app = bootstrap(service()).build().unwrap();
        let (status, echoed, _) = request(app, "/v0/no-such-route", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            echoed
                .as_deref()
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
            "the middleware covers unmatched routes too: {echoed:?}"
        );
    }

    /// Graceful shutdown on a test router: a request in flight when the
    /// shutdown resolves must complete, and serve must return Ok only after
    /// it does.
    #[tokio::test]
    async fn serve_drains_in_flight_requests_on_shutdown() {
        #[derive(Clone)]
        struct Gate {
            entered: tokio::sync::mpsc::Sender<()>,
            release: std::sync::Arc<tokio::sync::Notify>,
        }
        async fn hold(gate: axum::extract::State<Gate>) -> &'static str {
            gate.entered.send(()).await.ok();
            gate.release.notified().await;
            "released"
        }

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel(1);
        let gate = Gate {
            entered: entered_tx,
            release: std::sync::Arc::new(tokio::sync::Notify::new()),
        };
        let service = axum::Router::new()
            .route("/hang", get(hold))
            .with_state(gate.clone());
        let app = bootstrap(service).build().unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let mut serve = tokio::spawn(serve(listener, app, async move {
            let _ = shutdown_rx.await;
        }));

        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            stream
                .write_all(b"GET /v0/hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).into_owned()
        });

        // the request is now inside the handler; shut down mid-request
        entered_rx.recv().await.unwrap();
        shutdown_tx.send(()).unwrap();
        // serve must still be draining while the request hangs
        if let Ok(result) =
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut serve).await
        {
            panic!("serve finished with {result:?} while a request was in flight");
        }

        gate.release.notify_one();
        let response = client.await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "drained, not aborted: {response}"
        );
        assert!(
            response.ends_with("released"),
            "the handler ran to completion"
        );
        serve
            .await
            .unwrap()
            .expect("serve returns Ok after the drain");
    }
}
