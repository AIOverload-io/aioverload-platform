//! The IAM OpenAPI contract: assembled from the route annotations (utoipa),
//! exposed by the hosting `aioverload-app` at `/v0/openapi/iam` and in
//! `/openapi.json`, committed as the baseline the CI diffs — and
//! the carrier of each route's action/resource contract, through the
//! `x-aioverload-contract` extension the policy generator consumes.
//!
//! Every route annotation carries its contract as an extension, so the
//! document is the single source of truth for three consumers:
//!
//! - the **guard**, whose registry resolves `(method, path)` to the contract;
//! - the **policy generator**, which turns the contracts into the Cedar
//!   schema and baseline policies;
//! - external **tooling**, which reads the same public document.
//!
//! The baseline is committed at `contracts/openapi.json`; the drift test in
//! this module fails when the document changes without regeneration
//! (`UPDATE_CONTRACTS=1 cargo test` regenerates).

use std::path::Path;

use aioverload_iam::guard::RouteContract;
use aioverload_shared::SharedResult;
use utoipa::OpenApi;

use crate::{admin, deployment_credentials, http};

/// The extension key carrying each route's action/resource contract.
pub const CONTRACT_EXTENSION: &str = "x-aioverload-contract";

/// The assembled OpenAPI document of the IAM API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "AiOverload IAM",
        version = "0.1.0",
        description = "Identity and access: token exchange, delegations, NATS credentials, command proofs, principal, role and API-key administration, and the audit query. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::exchange,
        http::create_delegation,
        http::read_delegation,
        http::revoke_delegation,
        http::mint_nats_credentials,
        http::mint_command_proof,
        deployment_credentials::provision_deployment_credential,
        deployment_credentials::renew_deployment_credential,
        deployment_credentials::revoke_deployment_credential,
        admin::list_principals,
        admin::create_principal,
        admin::read_principal,
        admin::assign_roles,
        admin::assign_scopes,
        admin::disable_principal,
        admin::enable_principal,
        admin::create_api_key,
        admin::revoke_api_key,
        admin::query_audit,
    ),
    components(schemas(
        http::ExchangeRequest,
        http::TokenResponse,
        http::CreateDelegationRequest,
        http::DelegationResponse,
        http::DelegationIntrospection,
        http::NatsCredentialsResponse,
        http::CommandProofRequest,
        http::CommandProofResponse,
        deployment_credentials::ProvisionRequest,
        deployment_credentials::ProvisionResponse,
        deployment_credentials::RenewRequest,
        deployment_credentials::RenewResponse,
        admin::PrincipalSummary,
        admin::CreatePrincipalRequest,
        admin::PrincipalDetail,
        admin::DelegationSummary,
        admin::SetRolesRequest,
        admin::RolesResponse,
        admin::SetScopesRequest,
        admin::ScopesResponse,
        admin::CreateApiKeyRequest,
        admin::ApiKeyResponse,
        admin::ApiKeyState,
        admin::PrincipalLifecycleResponse,
        admin::AuditEntry,
        admin::AuditPage,
    )),
    tags(
        (name = "auth", description = "The doors in: exchange, delegations, NATS credentials, command proofs"),
        (name = "deployments", description = "Per-deployment NATS credentials: provision, renew, revoke (ADR-0021)"),
        (name = "admin", description = "Principal, role and API-key administration, the audit query"),
    )
)]
pub struct ApiDoc;

/// The OpenAPI document.
#[must_use]
pub fn api_doc() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// The OpenAPI document as JSON (deterministic pretty-print).
///
/// # Errors
///
/// Returns an error when serialization fails (cannot fail for this document).
pub fn api_doc_json() -> SharedResult<serde_json::Value> {
    serde_json::to_value(api_doc())
        .map_err(|e| format!("failed to serialize the OpenAPI document: {e}").into())
}

/// Where the committed baseline lives, relative to the workspace root.
pub const BASELINE_PATH: &str = "contracts/openapi.json";

/// Writes the committed baseline document.
///
/// # Errors
///
/// Returns an error when the directory or the file cannot be written.
pub fn write_baseline(workspace_root: &Path) -> SharedResult<()> {
    write_pretty(&workspace_root.join(BASELINE_PATH), &api_doc_json()?)
}

/// Parses every route's action/resource contract out of the document — the
/// single source of truth the guard and the policy generator share.
///
/// # Errors
///
/// Returns an error when an operation misses its contract extension or a
/// contract does not parse; a route without a declared contract must be a
/// build-time mistake here, never a silent gap.
pub fn contracts() -> SharedResult<Vec<RouteContract>> {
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
            let mut contract: RouteContract =
                serde_json::from_value(extension.clone()).map_err(|e| {
                    format!("the {CONTRACT_EXTENSION} of {method} {path} is malformed: {e}")
                })?;
            contract.method = method.to_ascii_uppercase();
            contract.path = path.clone();
            contract.operation_id = operation
                .get("operationId")
                .and_then(|id| id.as_str())
                .unwrap_or_default()
                .to_string();
            contracts.push(contract);
        }
    }
    Ok(contracts)
}

/// Pretty, deterministic JSON for committed baselines.
fn render_pretty(value: &serde_json::Value) -> SharedResult<String> {
    let pretty = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize the contract: {e}"))?;
    Ok(format!("{pretty}\n"))
}

/// Writes one pretty JSON file, creating parent directories.
fn write_pretty(path: &Path, value: &serde_json::Value) -> SharedResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }
    std::fs::write(path, render_pretty(value)?)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The workspace root, three levels above this crate (`..` from `server/`).
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../aioverload-iam")
    }

    #[test]
    fn every_route_declares_its_contract() -> SharedResult<()> {
        let contracts = contracts()?;
        assert_eq!(
            contracts.len(),
            19,
            "the nineteen planned endpoints carry nineteen contracts"
        );
        for contract in &contracts {
            assert!(!contract.action.is_empty(), "{:?}", contract.path);
            assert!(!contract.resource.kind.is_empty(), "{:?}", contract.path);
        }
        Ok(())
    }

    #[test]
    fn the_planned_endpoints_are_exactly_the_declared_ones() -> SharedResult<()> {
        let contracts = contracts()?;
        let mut declared: Vec<String> = contracts
            .iter()
            .map(|contract| contract.route_name())
            .collect();
        declared.sort();
        assert_eq!(
            declared,
            [
                "GET /v0/audit",
                "GET /v0/delegations/{id}",
                "GET /v0/principals",
                "GET /v0/principals/{id}",
                "POST /v0/api-keys",
                "POST /v0/api-keys/{id}/revoke",
                "POST /v0/command-proofs",
                "POST /v0/delegations",
                "POST /v0/delegations/{id}/revoke",
                "POST /v0/deployment-credentials",
                "POST /v0/deployment-credentials/{id}/renew",
                "POST /v0/deployment-credentials/{id}/revoke",
                "POST /v0/nats-credentials",
                "POST /v0/principals",
                "POST /v0/principals/{id}/disable",
                "POST /v0/principals/{id}/enable",
                "POST /v0/principals/{id}/roles",
                "POST /v0/principals/{id}/scopes",
                "POST /v0/tokens/exchange",
            ]
        );
        Ok(())
    }

    #[test]
    fn public_routes_are_declared_public() -> SharedResult<()> {
        let contracts = contracts()?;
        let public: Vec<&str> = contracts
            .iter()
            .filter(|contract| contract.access == aioverload_iam::guard::Access::Public)
            .map(|contract| contract.path.as_str())
            .collect();
        // The exchange must work before anyone is authenticated; the renewal
        // authenticates by possession proof (ADR-0021 §4).
        assert_eq!(
            public,
            [
                "/v0/deployment-credentials/{id}/renew",
                "/v0/tokens/exchange"
            ]
        );
        let exchange = contracts
            .iter()
            .find(|contract| contract.path == "/v0/tokens/exchange")
            .expect("the exchange route is declared");
        assert_eq!(exchange.access, aioverload_iam::guard::Access::Public);
        Ok(())
    }

    /// The drift gate: the committed baseline must match the assembled
    /// document. Regenerate after an intentional change with
    /// `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn committed_openapi_baseline_matches_the_document() -> SharedResult<()> {
        let baseline_path = workspace_root().join(BASELINE_PATH);
        let generated = render_pretty(&api_doc_json()?)?;
        if std::env::var("UPDATE_CONTRACTS").as_deref() == Ok("1") {
            write_baseline(&workspace_root())?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(&baseline_path).map_err(|e| {
            format!(
                "no committed OpenAPI baseline at `{}` (run UPDATE_CONTRACTS=1 cargo test to create it): {e}",
                baseline_path.display()
            )
        })?;
        if committed != generated {
            return Err(
                "the OpenAPI document drifted from the committed baseline; regenerate with UPDATE_CONTRACTS=1 cargo test and review the diff"
                    .into(),
            );
        }
        Ok(())
    }
}
