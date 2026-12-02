//! The harness OpenAPI contract: the session API as one document.
//!
//! Assembled from the route annotations ([`utoipa`]), served at
//! `/openapi.json`, committed as the CI baseline (`contracts/openapi.json`,
//! regenerated with `UPDATE_CONTRACTS=1 cargo test`) — and the carrier of
//! each route's action/resource contract through the
//! [`CONTRACT_EXTENSION`] the policy generator and the guard consume.
//!
//! The launcher and the bridge code against this exact document (the
//! same plan.json routes): the committed baseline is what makes the
//! parallel builds honest — drift fails CI here before it can bite
//! either consumer.
//!
//! The document is the single source of truth for three consumers:
//!
//! - the **guard** ([`crate::guard`]), whose registry resolves
//!   `(method, path)` to the contract — [`contracts`] fails when any
//!   operation misses its contract, which is why the daemon refuses to
//!   start without one;
//! - the **policy generator**, which turns the contracts (plus the tool
//!   catalog's own contracts) into the Cedar schema and baseline
//!   policies;
//! - external **tooling**, which reads the same public document.

use std::path::Path;

use aioverload_shared::SharedResult;
use axum::response::IntoResponse;
use utoipa::OpenApi;

use crate::http;

/// The extension key carrying each route's action/resource contract.
pub const CONTRACT_EXTENSION: &str = "x-aioverload-contract";

/// Where the committed baseline lives, relative to the crate root.
pub const BASELINE_PATH: &str = "contracts/openapi.json";

/// The assembled OpenAPI document of the harness session API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "AiOverload Harness",
        version = "0.1.0",
        description = "The AiOverload agent runtime: sessions over rig providers, MCP tools, Cedar-gated tool calls, the codex session-event taxonomy, rollout session logs. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::create_session,
        http::read_session,
        http::send_message,
        http::stop_turn,
        http::stream_events,
    ),
    components(schemas(
        crate::session::SessionRecord,
        crate::session::SessionStatus,
        crate::session::SessionStarted,
        crate::session::UserMessage,
        crate::session::AgentMessage,
        crate::session::ToolCall,
        crate::session::ToolResult,
        crate::session::SessionError,
        crate::session::TurnExit,
        http::CreateSessionRequest,
        http::SendMessageRequest,
        http::ErrorDto,
    )),
    tags(
        (name = "sessions", description = "Create sessions, send messages with streamed events, stop turns, replay events"),
    )
)]
pub struct ApiDoc;

/// The OpenAPI document.
#[must_use]
pub fn api_doc() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// The OpenAPI document as JSON.
///
/// # Errors
///
/// Returns an error when serialization fails (cannot fail for this
/// document).
pub fn api_doc_json() -> SharedResult<serde_json::Value> {
    serde_json::to_value(api_doc())
        .map_err(|e| format!("failed to serialize the OpenAPI document: {e}").into())
}

/// The `GET /openapi.json` handler: the document, pretty-printed.
pub async fn serve() -> axum::response::Response {
    match api_doc_json().map(|doc| serde_json::to_string_pretty(&doc)) {
        // infallible for this document, but a broken document must not 500
        // without saying why
        Ok(Ok(body)) => (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        _ => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "failed to serialize the OpenAPI document",
        )
            .into_response(),
    }
}

/// Parses every route's action/resource contract out of the document — the
/// single source of truth the guard and the policy generator share.
///
/// The contract is *mandatory*: an operation without the
/// [`CONTRACT_EXTENSION`] is a build-time mistake and errors here, which is
/// why the daemon refuses to start when this fails.
///
/// # Errors
///
/// Returns an error when the document has no paths, an operation misses its
/// contract extension, a contract is malformed, or an operation carries no
/// operation id.
pub fn contracts() -> SharedResult<Vec<aioverload_iam::guard::RouteContract>> {
    parse_contracts()
}

/// Parses every operation's contract extension into `T`, filling the
/// method, path and operation id from the operation's position in the
/// document, and refusing anything incomplete.
fn parse_contracts<T: serde::de::DeserializeOwned + serde::Serialize>() -> SharedResult<Vec<T>> {
    let doc = api_doc_json()?;
    let paths = doc
        .get("paths")
        .and_then(|paths| paths.as_object())
        .ok_or_else(|| "the OpenAPI document has no paths".to_string())?;
    let mut contracts = Vec::new();
    for (path, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
        for (method, operation) in operations {
            if !matches!(
                method.as_str(),
                "get" | "put" | "post" | "delete" | "patch" | "options" | "head" | "trace"
            ) {
                continue;
            }
            let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                return Err(format!(
                    "the route {method} {path} declares no {CONTRACT_EXTENSION}; undeclared routes are denied, so declare the contract or remove the route"
                )
                .into());
            };
            let mut contract: T = serde_json::from_value(extension.clone()).map_err(|e| {
                format!("the {CONTRACT_EXTENSION} of {method} {path} is malformed: {e}")
            })?;
            fill_positional(&mut contract, method, path, operation)?;
            contracts.push(contract);
        }
    }
    Ok(contracts)
}

/// Fills a contract's positional fields from its operation. iam's guard
/// fills the same fields from the same document position.
fn fill_positional<T: serde::Serialize + serde::de::DeserializeOwned>(
    contract: &mut T,
    method: &str,
    path: &str,
    operation: &serde_json::Value,
) -> SharedResult<()> {
    let mut value = serde_json::to_value(&*contract)
        .map_err(|e| format!("the contract of {method} {path} cannot be re-serialized: {e}"))?;
    let Some(object) = value.as_object_mut() else {
        return Err(format!("the contract of {method} {path} is not an object").into());
    };
    object.insert("method".into(), method.to_ascii_uppercase().into());
    object.insert("path".into(), path.into());
    let operation_id = operation
        .get("operationId")
        .and_then(|id| id.as_str())
        .ok_or_else(|| format!("the route {method} {path} declares no operation id"))?
        .to_string();
    object.insert("operation_id".into(), operation_id.into());
    *contract = serde_json::from_value(value)
        .map_err(|e| format!("the contract of {method} {path} cannot be re-parsed: {e}"))?;
    Ok(())
}

/// The startup check: every route declares a complete contract, and the
/// five planned v0 routes are all present. The daemon refuses to serve
/// without it.
///
/// # Errors
///
/// Returns an error naming the first missing or incomplete route.
pub fn check() -> SharedResult<()> {
    let contracts = contracts()?;
    let expected = [
        ("POST", "/v0/sessions", "harness.sessions.create"),
        ("GET", "/v0/sessions/{id}", "harness.sessions.read"),
        (
            "POST",
            "/v0/sessions/{id}/messages",
            "harness.sessions.message",
        ),
        ("POST", "/v0/sessions/{id}/stop", "harness.sessions.stop"),
        ("GET", "/v0/sessions/{id}/events", "harness.sessions.events"),
    ];
    if contracts.len() != expected.len() {
        return Err(format!(
            "the API declares {} contracts, expected {}",
            contracts.len(),
            expected.len()
        )
        .into());
    }
    for (method, path, action) in expected {
        let found = contracts.iter().any(|contract| {
            contract.method == method && contract.path == path && contract.action == action
        });
        if !found {
            return Err(
                format!("the API is missing the contract for {method} {path} ({action})").into(),
            );
        }
    }
    Ok(())
}

/// Writes the committed baseline document.
///
/// # Errors
///
/// Returns an error when the directory or the file cannot be written.
pub fn write_baseline(crate_root: &Path) -> SharedResult<()> {
    let path = crate_root.join(BASELINE_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&path, serde_json::to_string_pretty(&api_doc_json()?)?)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

/// Writes the committed Cedar artifacts (schema and baseline) generated
/// from the route contracts plus the committed tool catalog — the same
/// generation the daemon runs at startup and the drift tests pin.
///
/// # Errors
///
/// Returns an error when the contracts are malformed or the files cannot
/// be written.
pub fn write_cedar_baseline(crate_root: &Path) -> SharedResult<()> {
    let routes = contracts()?;
    let catalog = crate::tools::ToolCatalog::load_committed()?;
    let contracts = crate::permissions::cedar_contracts(routes, &catalog);
    let generated = aioverload_iam::policy_gen::generate(&contracts)?;
    aioverload_iam::policy_gen::write_contracts(crate_root, &generated)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The crate root from `CARGO_MANIFEST_DIR`, for the drift test.
    fn crate_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    /// Every route declares a complete contract, and the five planned v0
    /// routes are all present — the launcher codes against exactly
    /// these.
    #[test]
    fn every_route_declares_a_complete_contract() -> SharedResult<()> {
        let contracts = contracts()?;
        assert_eq!(contracts.len(), 5, "the five planned v0 routes");
        for contract in &contracts {
            assert!(!contract.action.is_empty(), "{:?}", contract.route_name());
            assert!(!contract.resource.kind.is_empty());
            assert!(!contract.operation_id.is_empty());
            assert_eq!(contract.access, aioverload_iam::guard::Access::SignedIn);
        }
        check()?;
        Ok(())
    }

    /// The contracts carry the plan's actions and resources, with the
    /// adopted `who` (ADR-0012): create is any authenticated (owning what
    /// it creates — an agent creates for its delegator, the substituted
    /// principal), the per-session routes are the session's owner or an
    /// org-admin, the owner arm resolved from this service's own store.
    #[test]
    fn contracts_carry_the_expected_actions_and_resources() -> SharedResult<()> {
        let contracts = contracts()?;
        let find = |action: &str| {
            contracts
                .iter()
                .find(|contract| contract.action == action)
                .unwrap_or_else(|| panic!("the contract for {action} is missing"))
        };
        assert_eq!(
            find("harness.sessions.read").resource.selector,
            aioverload_iam::guard::ResourceSelector::PathParam {
                name: "id".to_string()
            }
        );
        assert_eq!(
            find("harness.sessions.read").resource.kind,
            "HarnessSession"
        );
        assert_eq!(
            find("harness.sessions.create").resource.selector,
            aioverload_iam::guard::ResourceSelector::Literal {
                id: "new".to_string()
            }
        );
        // create: any authenticated, and never a self condition (the
        // create resource id is the literal "new")
        assert!(!find("harness.sessions.create").who.self_resource);
        assert_eq!(
            find("harness.sessions.create").who.roles,
            Vec::<String>::new()
        );
        assert!(!find("harness.sessions.create").who.owner);
        for action in [
            "harness.sessions.read",
            "harness.sessions.message",
            "harness.sessions.stop",
            "harness.sessions.events",
        ] {
            assert_eq!(
                find(action).who.roles,
                vec!["org-admin".to_string()],
                "the org-admin arm on {action}"
            );
            assert!(
                find(action).who.owner,
                "the owner arm on {action} — the adopted who (ADR-0012)"
            );
        }
        Ok(())
    }

    /// The committed baseline is exactly the document the routes build —
    /// drift in either direction fails here. `UPDATE_CONTRACTS=1 cargo
    /// test` regenerates.
    #[test]
    fn the_committed_baseline_matches_the_routes() -> SharedResult<()> {
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            write_baseline(&crate_root())?;
            write_cedar_baseline(&crate_root())?;
            write_event_schemas(&crate_root())?;
            return Ok(());
        }
        let baseline = std::fs::read_to_string(crate_root().join(BASELINE_PATH))
            .map_err(|e| format!("the committed baseline is missing: {e}"))?;
        let baseline: serde_json::Value =
            serde_json::from_str(&baseline).map_err(|e| format!("malformed baseline: {e}"))?;
        let doc = api_doc_json()?;
        assert_eq!(
            doc, baseline,
            "the OpenAPI document drifted from contracts/openapi.json — regenerate with UPDATE_CONTRACTS=1 cargo test, or version the change (v0)"
        );
        Ok(())
    }

    /// The event schemas of the session taxonomy are committed and match
    /// the types — one schema per subject, the events crate's own rule.
    fn write_event_schemas(crate_root: &std::path::Path) -> SharedResult<()> {
        let dir = crate_root.join("contracts/schemas");
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        for (subject, schema) in crate::session::event_schemas() {
            let json = serde_json::to_string_pretty(&schema)
                .map_err(|e| format!("the schema of `{subject}` cannot be serialized: {e}"))?;
            std::fs::write(
                dir.join(format!("{subject}.schema.json")),
                format!("{json}\n"),
            )
            .map_err(|e| format!("failed to write the schema of `{subject}`: {e}"))?;
        }
        Ok(())
    }

    /// The committed event schemas match the taxonomy types — a breaking
    /// payload change must bump the subject version segment, not edit
    /// the schema in place (ADR-0002).
    #[test]
    fn the_committed_event_schemas_match_the_types() -> SharedResult<()> {
        let dir = crate_root().join("contracts/schemas");
        for (subject, schema) in crate::session::event_schemas() {
            let committed = std::fs::read_to_string(dir.join(format!("{subject}.schema.json")))
                .map_err(|e| {
                    format!(
                        "the committed schema of `harness.v0.{subject}` is missing: {e} — regenerate with UPDATE_CONTRACTS=1 cargo test"
                    )
                })?;
            let generated = serde_json::to_string_pretty(&schema)?;
            assert_eq!(
                committed.trim_end(),
                generated,
                "the schema of `harness.v0.{subject}` drifted from the type — regenerate with UPDATE_CONTRACTS=1 cargo test, or bump the subject version"
            );
        }
        Ok(())
    }

    /// The document serves as JSON with the five path templates.
    #[test]
    fn the_document_serves_as_json() -> SharedResult<()> {
        let doc = api_doc_json()?;
        let paths = doc
            .get("paths")
            .and_then(|p| p.as_object())
            .cloned()
            .unwrap();
        assert_eq!(paths.len(), 5, "five path templates cover the five routes");
        assert!(paths.contains_key("/v0/sessions"));
        assert!(paths.contains_key("/v0/sessions/{id}"));
        assert!(paths.contains_key("/v0/sessions/{id}/messages"));
        assert!(paths.contains_key("/v0/sessions/{id}/stop"));
        assert!(paths.contains_key("/v0/sessions/{id}/events"));
        let doc_title = doc
            .pointer("/info/title")
            .and_then(|t| t.as_str())
            .unwrap_or_default();
        assert_eq!(doc_title, "AiOverload Harness");
        Ok(())
    }
}
