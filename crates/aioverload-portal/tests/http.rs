//! The portal's HTTP proofs: the assets serve with the strict security
//! headers, the health probe answers, every unknown route is a 404, and the
//! committed assets keep the presentation-only rules (no `innerHTML`, no
//! `localStorage`, no cookie, no external origin, no inline script).

use aioverload_portal::router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

/// One GET through the router, returning (status, headers, body).
async fn get(path: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = router()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

/// The CSP every answer must carry: self-only, no inline, no framing.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// What every answer carries, whatever the route: the strict security headers
/// this crate's own layer sets, and the request id the shared request scope
/// (`instrument_requests`, applied outside that layer) assigns.
fn assert_every_answer_headers(headers: &axum::http::HeaderMap) {
    assert!(
        headers.get("x-request-id").is_some(),
        "the shared request scope wraps every answer, the 404 fallback included"
    );
    assert_eq!(
        headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        CSP,
        "the strict CSP rides every answer"
    );
    assert_eq!(
        headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(
        headers
            .get(header::HeaderName::from_static(
                "cross-origin-opener-policy"
            ))
            .unwrap(),
        "same-origin"
    );
}

#[tokio::test]
async fn the_index_serves_with_the_strict_security_headers() {
    let (status, headers, body) = get("/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_every_answer_headers(&headers);
    assert!(body.contains("<title>AiOverload Portal</title>"));
    assert!(body.contains("/assets/app.js"));
}

#[tokio::test]
async fn the_assets_serve_with_their_content_types() {
    for (path, content_type, marker) in [
        ("/assets/styles.css", "text/css; charset=utf-8", ".topbar"),
        (
            "/assets/api.js",
            "text/javascript; charset=utf-8",
            "createClient",
        ),
        (
            "/assets/app.js",
            "text/javascript; charset=utf-8",
            "sessionStorage",
        ),
    ] {
        let (status, headers, body) = get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            content_type,
            "{path}"
        );
        assert_every_answer_headers(&headers);
        assert!(body.contains(marker), "{path} carries its marker");
    }
}

#[tokio::test]
async fn the_health_probe_answers() {
    let (status, headers, body) = get("/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_every_answer_headers(&headers);
    assert_eq!(body, "ok");
}

#[tokio::test]
async fn every_unknown_route_is_a_404_with_the_security_headers() {
    for path in [
        "/v0/items",
        "/v0/projects",
        "/v0/tokens/exchange",
        "/v0/agents",
        "/webhooks/github",
        "/no-such-route",
        "/assets/unknown.js",
        "/assets/",
        "/index.html",
        "/login",
    ] {
        let (status, headers, _) = get(path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} is not served");
        assert_every_answer_headers(&headers);
    }
}

#[tokio::test]
async fn the_portal_never_proxies_the_api() {
    // The portal holds no upstream: an API path is a plain 404 here, never a
    // forwarded call (the gateway routes /v0 to the daemons, not here).
    let response = router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v0/tokens/exchange")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn the_assets_keep_the_presentation_only_rules() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    let html = read("index.html");
    let css = read("styles.css");
    let api = read("api.js");
    let app = read("app.js");

    // no DOM injection sink, no persistent or ambient credential store
    for (name, source) in [("api.js", &api), ("app.js", &app)] {
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "localStorage",
            "document.cookie",
        ] {
            assert!(
                !source.contains(forbidden),
                "{name} must never use `{forbidden}`"
            );
        }
    }
    // the session token lives in sessionStorage only, and the password is
    // never written anywhere
    assert!(app.contains("sessionStorage"));
    assert!(!app.contains("localStorage"));

    // no external origin: every reference is same-origin
    for (name, source) in [
        ("index.html", &html),
        ("styles.css", &css),
        ("api.js", &api),
        ("app.js", &app),
    ] {
        for forbidden in ["https://", "http://", "//cdn", "@import"] {
            assert!(
                !source.contains(forbidden),
                "{name} must never reference `{forbidden}` (same-origin only)"
            );
        }
    }

    // no inline script or style in the page (the CSP forbids them)
    assert!(!html.contains("<script>"), "no inline script");
    assert!(!html.contains("style="), "no inline style attribute");
    let script_tags = html.matches("<script").count();
    assert_eq!(script_tags, 1, "exactly one module script tag");
    assert!(html.contains("<script type=\"module\" src=\"/assets/app.js\">"));
}
