//! The workflows OpenAPI contract: the dual-face HTTP API as one document.
//!
//! Assembled from the route annotations ([`utoipa`]), served at
//! `/openapi.json`, committed as the CI baseline (`contracts/openapi.json`,
//! regenerated with `UPDATE_CONTRACTS=1 cargo test`) — and the carrier of
//! each route's action/resource contract through the
//! [`CONTRACT_EXTENSION`] the policy generator consumes.
//!
//! The document is the single source of truth for three consumers:
//!
//! - the **guard** ([`crate::guard`]), whose registry resolves
//!   `(method, path)` to the contract — [`contracts`] fails when any
//!   operation misses its contract, which is why the daemon refuses to
//!   start without one;
//! - the **policy generator**, which turns the contracts into the Cedar
//!   schema and baseline policies;
//! - external **tooling**, which reads the same public document.

use std::path::Path;

use aioverload_shared::SharedResult;
use axum::response::IntoResponse;
use utoipa::OpenApi;

use crate::http;

/// The extension key carrying each route's action/resource contract.
pub const CONTRACT_EXTENSION: &str = "x-aioverload-contract";

/// Where the committed baseline lives, relative to the workspace root.
pub const BASELINE_PATH: &str = "contracts/openapi.json";

/// The assembled OpenAPI document of the workflows API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "AiOverload Workflows",
        version = "0.1.0",
        description = "Durable workflow orchestration: versioned WorkflowDefinitions as data, one generic interpreter, guarded executions, approvals on iam. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::publish_definition,
        http::list_definitions,
        http::read_definition,
        http::start_execution,
        http::list_executions,
        http::read_execution,
        http::read_execution_steps,
        http::signal_execution,
        http::cancel_execution,
        http::decide_approval,
    ),
    components(schemas(
        crate::definition::WorkflowDefinition,
        crate::definition::StepDefinition,
        crate::definition::StepKind,
        crate::definition::AgentSpec,
        crate::definition::ActionSpec,
        crate::definition::WaitSpec,
        crate::definition::ApprovalSpec,
        crate::definition::ConditionSpec,
        crate::definition::Condition,
        crate::definition::ParallelSpec,
        crate::definition::SubworkflowSpec,
        crate::contracts::PublishDefinitionRequest,
        crate::contracts::PublishedDefinition,
        crate::contracts::DefinitionRecord,
        crate::contracts::StartExecutionRequest,
        crate::contracts::StartedExecution,
        crate::contracts::SignalRequest,
        crate::contracts::DecideApprovalRequest,
        crate::contracts::ApprovalDecision,
        crate::contracts::ExecutionView,
        crate::contracts::ExecutionDetail,
        crate::contracts::ExecutionOutcome,
        crate::contracts::OutcomeStatus,
        crate::contracts::StepExecutionView,
        crate::contracts::StepRecordOut,
        crate::contracts::StepStatus,
        crate::contracts::ExecutionStarted,
        crate::contracts::ExecutionCompleted,
        crate::contracts::ActionCommand,
        crate::contracts::EffectOutcome,
        crate::contracts::EffectStatus,
        crate::contracts::DecideCommand,
        crate::contracts::ApprovalSignal,
        crate::contracts::AgentRunCommand,
        http::ErrorDto,
    )),
    tags(
        (name = "definitions", description = "Publish and read immutable workflow definitions"),
        (name = "executions", description = "Start, signal, cancel and query executions"),
        (name = "approvals", description = "Decide pending approvals"),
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
            let mut contract: aioverload_iam::guard::RouteContract =
                serde_json::from_value(extension.clone()).map_err(|e| {
                    format!("the {CONTRACT_EXTENSION} of {method} {path} is malformed: {e}")
                })?;
            contract.method = method.to_ascii_uppercase();
            contract.path = path.clone();
            contract.operation_id = operation
                .get("operationId")
                .and_then(|id| id.as_str())
                .ok_or_else(|| format!("the route {method} {path} declares no operation id"))?
                .to_string();
            contracts.push(contract);
        }
    }
    Ok(contracts)
}

/// The startup check: every route declares a complete contract, and the
/// planned v0 routes are all present. The daemon refuses to serve without
/// it.
///
/// # Errors
///
/// Returns an error naming the first missing or incomplete route.
pub fn check() -> SharedResult<()> {
    let contracts = contracts()?;
    let expected = [
        ("POST", "/v0/definitions", "workflows.definitions.publish"),
        ("GET", "/v0/definitions", "workflows.definitions.list"),
        (
            "GET",
            "/v0/definitions/{name}/{version}",
            "workflows.definitions.read",
        ),
        ("POST", "/v0/executions", "workflows.executions.start"),
        ("GET", "/v0/executions", "workflows.executions.list"),
        ("GET", "/v0/executions/{id}", "workflows.executions.get"),
        (
            "GET",
            "/v0/executions/{id}/steps",
            "workflows.executions.get",
        ),
        (
            "POST",
            "/v0/executions/{id}/signals",
            "workflows.executions.signal",
        ),
        (
            "POST",
            "/v0/executions/{id}/cancel",
            "workflows.executions.cancel",
        ),
        (
            "POST",
            "/v0/executions/{id}/approvals/decide",
            "workflows.approvals.decide",
        ),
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

    /// The workspace root from `CARGO_MANIFEST_DIR`, for the drift test.
    fn workspace_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn every_route_declares_a_complete_contract() -> SharedResult<()> {
        let contracts = contracts()?;
        assert_eq!(contracts.len(), 10, "the ten planned v0 routes");
        for contract in &contracts {
            assert!(!contract.action.is_empty(), "{:?}", contract.route_name());
            assert!(!contract.resource.kind.is_empty());
            assert!(!contract.operation_id.is_empty());
            assert_eq!(contract.access, aioverload_iam::guard::Access::SignedIn);
        }
        check()?;
        Ok(())
    }

    #[test]
    fn contracts_carry_the_expected_actions_and_resources() {
        let contracts = contracts().unwrap();
        let find = |action: &str| {
            contracts
                .iter()
                .find(|contract| contract.action == action)
                .unwrap_or_else(|| panic!("the contract for {action} is missing"))
        };
        assert_eq!(
            find("workflows.executions.get").resource.selector,
            aioverload_iam::guard::ResourceSelector::PathParam {
                name: "id".to_string()
            }
        );
        assert_eq!(
            find("workflows.executions.get").resource.kind,
            "WorkflowExecution"
        );
        assert_eq!(
            find("workflows.executions.list").resource.selector,
            aioverload_iam::guard::ResourceSelector::Literal {
                id: "all".to_string()
            }
        );
        // any authenticated principal may start — empty conditions
        assert!(!find("workflows.executions.start").who.self_resource);
        assert_eq!(
            find("workflows.executions.start").who.roles,
            Vec::<String>::new()
        );
        assert_eq!(
            find("workflows.executions.list").who.roles,
            vec!["org-admin".to_string()]
        );
        // the per-request execution routes gate on the resolved owner
        for gated in [
            "workflows.executions.get",
            "workflows.executions.signal",
            "workflows.executions.cancel",
        ] {
            assert!(find(gated).who.owner, "{gated} gates on the owner");
        }
        // the approval decision gates on the assigned approver (owner)
        assert_eq!(find("workflows.approvals.decide").resource.kind, "Approval");
        assert!(find("workflows.approvals.decide").who.owner);
        // publishing is administrative
        assert_eq!(
            find("workflows.definitions.publish").who.roles,
            vec!["org-admin".to_string()]
        );
    }

    /// The guard-contract fixture is iam's own committed contract: iam's
    /// committed OpenAPI document and this service's committed baseline
    /// both parse through iam's RouteContract type — drift in either repo
    /// fails here, not in production. The sibling checkout sits next to
    /// this repository (CI's test job fetches it; locally it must sit
    /// side by side for `cargo test` — the git dependency alone does not
    /// provide the file).
    #[test]
    fn the_contract_fixture_is_iam_s_committed_artifact() -> SharedResult<()> {
        let iam_doc = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../aioverload-iam/contracts/openapi.json");
        let raw = std::fs::read_to_string(&iam_doc)
            .map_err(|e| format!("iam's committed contract is missing: {e}"))?;
        let doc: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("iam's committed contract is malformed: {e}"))?;
        let paths = doc
            .get("paths")
            .and_then(|paths| paths.as_object())
            .ok_or_else(|| "iam's committed contract has no paths".to_string())?;
        let mut iam_contracts = Vec::new();
        for (path, item) in paths {
            for (method, operation) in item.as_object().into_iter().flatten() {
                let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                    continue;
                };
                let mut contract: aioverload_iam::guard::RouteContract =
                    serde_json::from_value(extension.clone())
                        .map_err(|e| format!("iam's own contract fails its own type: {e}"))?;
                contract.method = method.to_ascii_uppercase();
                contract.path = path.clone();
                iam_contracts.push(contract);
            }
        }
        assert!(
            !iam_contracts.is_empty(),
            "iam's committed document carries contracts"
        );

        // this service's committed baseline parses through the same type
        let baseline = std::fs::read_to_string(workspace_root().join(BASELINE_PATH))
            .map_err(|e| format!("the committed baseline is missing: {e}"))?;
        let baseline: serde_json::Value = serde_json::from_str(&baseline)
            .map_err(|e| format!("the committed baseline is malformed: {e}"))?;
        let mut mine = Vec::new();
        for (path, item) in baseline
            .get("paths")
            .and_then(|paths| paths.as_object())
            .into_iter()
            .flatten()
        {
            for (method, operation) in item.as_object().into_iter().flatten() {
                let Some(extension) = operation.get(CONTRACT_EXTENSION) else {
                    continue;
                };
                let mut contract: aioverload_iam::guard::RouteContract =
                    serde_json::from_value(extension.clone()).map_err(|e| {
                        format!("the committed baseline drifted from iam's wire format: {e}")
                    })?;
                contract.method = method.to_ascii_uppercase();
                contract.path = path.clone();
                mine.push(contract);
            }
        }
        assert_eq!(mine.len(), 10, "the ten routes parse through iam's type");
        Ok(())
    }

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
}
