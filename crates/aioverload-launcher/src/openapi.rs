//! The launcher OpenAPI contract: the launch API as one document.
//!
//! Assembled from the route annotations ([`utoipa`]), served at
//! `/openapi.json` from the service router, committed as the CI baseline
//! (`contracts/openapi.json`, regenerated with `UPDATE_CONTRACTS=1 cargo
//! test`) — and the carrier of each route's action/resource contract
//! through the [`CONTRACT_EXTENSION`] the IAM policy generator and guard
//! consume.
//!
//! The document is the single source of truth for three consumers:
//!
//! - the **guard** ([`crate::guard`]), whose registry resolves
//!   `(method, path)` to the contract — [`contracts`] fails when any
//!   operation misses its contract, which is why the daemon refuses to
//!   start without one;
//! - the **policy generator** (iam's `policy_gen`), which turns the
//!   contracts into the Cedar schema and baseline policies committed under
//!   `contracts/cedar/`;
//! - external **tooling**, which reads the same public document.

use axum::response::IntoResponse;
use std::path::Path;

use aioverload_shared::SharedResult;
use utoipa::OpenApi;

use crate::http;

/// The extension key carrying each route's action/resource contract.
pub const CONTRACT_EXTENSION: &str = "x-aioverload-contract";

/// Where the committed baseline lives, relative to the crate root.
pub const BASELINE_PATH: &str = "contracts/openapi.json";

/// The assembled OpenAPI document of the launcher API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "AiOverload Launcher",
        version = "0.1.0",
        description = "Agent launches: the harness adapter registry as data (universal ACP plus curated CLIs), the launch pipeline over iam, sandbox and the events backbone. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::launch_agent,
        http::read_run,
        http::stream_output,
        http::read_artifact,
        http::stop_run,
        http::list_harnesses,
    ),
    components(schemas(
        crate::launch::LaunchRequest,
        crate::state::RunRecord,
        crate::state::RunStatus,
        crate::state::RunEvent,
        crate::state::ArtifactRecord,
        http::ErrorDto,
        http::RunDto,
        http::HarnessDto,
    )),
    tags(
        (name = "agents", description = "Launch, inspect, stream, and stop agent runs"),
        (name = "harnesses", description = "The harness adapter catalog as data"),
    )
)]
pub struct ApiDoc;

/// `GET /openapi.json`: the committed OpenAPI document, served from the
/// router — the same surface the drift tests gate.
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

/// Fills a contract's positional fields from its operation.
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
/// six planned v0 routes are all present. The daemon refuses to serve
/// without it.
///
/// # Errors
///
/// Returns an error naming the first missing or incomplete route.
pub fn check() -> SharedResult<()> {
    let contracts = contracts()?;
    let expected = [
        ("POST", "/v0/agents", "launcher.agents.create"),
        ("GET", "/v0/agents/{id}", "launcher.agents.read"),
        ("GET", "/v0/agents/{id}/output", "launcher.agents.output"),
        (
            "GET",
            "/v0/agents/{id}/artifacts/{artifact_id}",
            "launcher.agents.read",
        ),
        ("POST", "/v0/agents/{id}/stop", "launcher.agents.stop"),
        ("GET", "/v0/harnesses", "launcher.harnesses.list"),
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
pub fn write_baseline(workspace_root: &Path) -> SharedResult<()> {
    let path = workspace_root.join(BASELINE_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&path, serde_json::to_string_pretty(&api_doc_json()?)?)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aioverload_iam::guard::{Access, ResourceSelector};

    fn workspace_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn every_route_declares_a_complete_contract() -> SharedResult<()> {
        let contracts = contracts()?;
        assert_eq!(contracts.len(), 6, "the six planned v0 routes");
        for contract in &contracts {
            assert!(!contract.action.is_empty(), "{:?}", contract.route_name());
            assert!(!contract.resource.kind.is_empty());
            assert!(!contract.operation_id.is_empty());
            assert_eq!(contract.access, Access::SignedIn);
        }
        check()?;
        Ok(())
    }

    #[test]
    fn contracts_carry_the_expected_actions_and_owners() {
        let contracts = contracts().unwrap();
        let find = |action: &str| {
            contracts
                .iter()
                .find(|contract| contract.action == action)
                .unwrap_or_else(|| panic!("the contract for {action} is missing"))
        };
        assert_eq!(find("launcher.agents.create").resource.kind, "LauncherRun");
        assert_eq!(
            find("launcher.agents.create").resource.selector,
            ResourceSelector::Literal {
                id: "new".to_string()
            }
        );
        assert!(!find("launcher.agents.create").who.owner);
        assert_eq!(
            find("launcher.agents.create").who.roles,
            Vec::<String>::new()
        );
        // the owner-gated trio: org-admin or the run's owner (ADR-0012)
        for action in [
            "launcher.agents.read",
            "launcher.agents.output",
            "launcher.agents.stop",
        ] {
            let contract = find(action);
            assert_eq!(contract.who.roles, vec!["org-admin".to_string()]);
            assert!(contract.who.owner, "{action} gates on ownership");
            assert!(!contract.who.self_resource);
            assert_eq!(
                contract.resource.selector,
                ResourceSelector::PathParam {
                    name: "id".to_string()
                }
            );
        }
        assert_eq!(
            find("launcher.harnesses.list").resource.kind,
            "LauncherHarness"
        );
        assert!(!find("launcher.harnesses.list").who.owner);
    }

    /// The committed baseline matches the routes — drift fails here, not in
    /// production. `UPDATE_CONTRACTS=1 cargo test` regenerates.
    #[test]
    fn the_committed_baseline_matches_the_routes() -> SharedResult<()> {
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            write_baseline(&workspace_root())?;
            return Ok(());
        }
        let baseline = std::fs::read_to_string(workspace_root().join(BASELINE_PATH))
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

    #[test]
    fn the_document_covers_the_planned_paths() {
        let doc = api_doc_json().unwrap();
        let paths = doc
            .get("paths")
            .and_then(|p| p.as_object())
            .cloned()
            .unwrap();
        assert_eq!(paths.len(), 6, "six path templates cover the six routes");
        assert!(paths.contains_key("/v0/agents"));
        assert!(paths.contains_key("/v0/agents/{id}/artifacts/{artifact_id}"));
        assert!(paths.contains_key("/v0/harnesses"));
        let doc_title = doc
            .pointer("/info/title")
            .and_then(|t| t.as_str())
            .unwrap_or_default();
        assert_eq!(doc_title, "AiOverload Launcher");
    }
}
