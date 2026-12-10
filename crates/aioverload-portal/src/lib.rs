//! The presentation-only Portal of the standalone stack (ADR-0032 §1, M2).
//!
//! The Portal serves its own static assets — one HTML page, one stylesheet
//! and two vanilla JavaScript modules, compiled into the binary with
//! [`include_str!`] — and nothing else. There is no framework, no npm, no
//! build step, no template and no server-side rendering: the binary holds
//! bytes and answers `GET`s.
//!
//! What the Portal is NOT, by design (the ADR-0028/ADR-0031 Portal rules,
//! carried by ADR-0032):
//!
//! - **no authoritative store, no database, no NATS, no object store** —
//!   the process holds no state beyond the compiled-in assets;
//! - **no token and no authorization logic** — the browser calls the
//!   guarded services same-origin through the API gateway with the
//!   caller's bearer; every route of every service keeps its IAM guard,
//!   which stays the only authorization layer and audits every decision;
//! - **no proxy, no BFF, no secret** — the Portal never sees a credential:
//!   the session token lives in the tab's `sessionStorage` and rides the
//!   browser's `Authorization` header straight to the gateway.
//!
//! Every response — the assets, the health probe and the 404 fallback —
//! carries the same strict security headers: a self-only Content-Security-
//! Policy (no inline script or style, no external origin), `nosniff`, no
//! referrer and no framing. The client renders every dynamic value with
//! `textContent`, never `innerHTML`.

use std::net::SocketAddr;

use aioverload_shared::SharedResult;
use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;

/// The service name (telemetry, config env prefix).
pub const SERVICE: &str = "portal";

/// The Content-Security-Policy of every answer: same-origin only, no inline
/// script or style, no external origin, never framed. The UI needs nothing
/// more — its data calls are same-origin `fetch`es to the gateway's API
/// prefixes.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; \
                   frame-ancestors 'none'; form-action 'self'";

/// The portal's configuration: the bind address and nothing else — there is
/// no credential to configure, ever.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PortalConfig {
    /// The HTTP face.
    pub http: HttpConfig,
}

impl PortalConfig {
    /// Loads the layered configuration (file, `PORTAL_`-prefixed env,
    /// `--set` overrides) through the shared loader.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or a value does not
    /// deserialize.
    pub fn load(
        file: Option<&std::path::Path>,
        overrides: &[(String, String)],
    ) -> SharedResult<PortalConfig> {
        aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
            file,
            env_prefix: "PORTAL_",
            overrides,
        })
    }

    /// Validates the configuration: the bind address must parse.
    ///
    /// # Errors
    ///
    /// Returns an error naming the offending value.
    pub fn validate(&self) -> SharedResult<()> {
        self.http.bind.parse::<SocketAddr>().map_err(|e| {
            format!(
                "http.bind `{}` is not a socket address: {e}",
                self.http.bind
            )
        })?;
        Ok(())
    }
}

/// The HTTP face.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HttpConfig {
    /// The address the portal binds. Inside the stack's private network the
    /// committed config binds `0.0.0.0:8920`; the default stays on the
    /// loopback for a bare local run.
    pub bind: String,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            bind: "127.0.0.1:8920".to_string(),
        }
    }
}

/// The compiled-in assets. Exact routes only — no wildcard, no path
/// traversal surface: anything not listed here is the 404 fallback.
const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLES_CSS: &str = include_str!("../assets/styles.css");
const API_JS: &str = include_str!("../assets/api.js");
const APP_JS: &str = include_str!("../assets/app.js");

/// One asset answer: the bytes, the content type and no stored copy — the
/// assets are tiny and the binary is the version.
fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// `GET /healthz`: the daemon answers (the container healthcheck).
async fn healthz() -> Response {
    asset("text/plain; charset=utf-8", "ok")
}

/// The security headers, set on EVERY answer — the assets, the health probe
/// and the fallback alike.
async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}

/// The portal's router: the index, the three assets, the health probe, and
/// a 404 fallback for everything else — including every `/v0` path, which
/// the gateway never routes here (the API prefixes belong to the daemons).
pub fn router() -> Router {
    let app = Router::new()
        .route(
            "/",
            get(|| async { asset("text/html; charset=utf-8", INDEX_HTML) }),
        )
        .route(
            "/assets/styles.css",
            get(|| async { asset("text/css; charset=utf-8", STYLES_CSS) }),
        )
        .route(
            "/assets/api.js",
            get(|| async { asset("text/javascript; charset=utf-8", API_JS) }),
        )
        .route(
            "/assets/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route("/healthz", get(healthz))
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn(security_headers));
    // outside the security headers: every answer, the 404 fallback included,
    // carries the request id and lands in the span
    aioverload_shared::http::instrument_requests(app)
}
