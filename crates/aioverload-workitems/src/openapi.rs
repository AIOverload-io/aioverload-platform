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
        title = "AiOverload Workitems",
        version = "0.1.0",
        description = "The agent-native work-item service: the provider-neutral WorkItem domain (Epic→Story hierarchy, status machines, delegation-validated assignment, agent proposals, activity history) with dual guarded faces. v0 is unstable."
    ),
    servers((url = "/", description = "this service")),
    paths(
        http::create_item,
        http::read_item,
        http::edit_item,
        http::reparent_item,
        http::assign_item,
        http::decide_item,
        http::transition_item,
        http::create_project,
        http::list_projects,
        http::read_project,
        http::list_project_items,
        http::edit_project,
        http::archive_project,
        http::restore_project,
        http::add_project_member,
        http::remove_project_member,
        http::add_project_repository,
        http::remove_project_repository,
    ),
    components(schemas(
        crate::contracts::WorkItem,
        crate::contracts::WorkItemType,
        crate::contracts::CurrentPr,
        crate::contracts::Proposal,
        crate::contracts::Activity,
        crate::contracts::ImplementationAttempt,
        crate::contracts::CreateItemRequest,
        crate::contracts::EditItemRequest,
        crate::contracts::ReparentRequest,
        crate::contracts::AssignItemRequest,
        crate::contracts::DecideRequest,
        crate::contracts::TransitionRequest,
        crate::contracts::RecordProposalParams,
        crate::contracts::RecordImplementationParams,
        crate::contracts::ItemCreated,
        crate::contracts::ItemAssigned,
        crate::contracts::ItemStatusChanged,
        crate::contracts::ProposalRecorded,
        crate::contracts::ImplementationRecorded,
        crate::contracts::Project,
        crate::contracts::ProjectMember,
        crate::contracts::ProjectRepository,
        crate::contracts::CreateProjectRequest,
        crate::contracts::EditProjectRequest,
        crate::contracts::AddProjectMemberRequest,
        crate::contracts::RemoveProjectMemberRequest,
        crate::contracts::AddProjectRepositoryRequest,
        crate::contracts::RemoveProjectRepositoryRequest,
        crate::contracts::ProjectCreated,
        crate::contracts::ProjectStatusChanged,
        crate::contracts::ProjectMemberAdded,
        crate::contracts::ProjectMemberRemoved,
        crate::contracts::ProjectRepositoryRegistered,
        crate::contracts::ProjectRepositoryRemoved,
        http::ItemDetail,
        http::ProjectDetail,
        http::ErrorDto,
    )),
    tags(
        (name = "items", description = "Create, read, edit, assign, decide and transition work items"),
        (name = "projects", description = "Create, list, read and edit projects; manage membership and repository references (ADR-0029)"),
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
        ("POST", "/v0/items", "workitems.items.create"),
        ("GET", "/v0/items/{id}", "workitems.items.get"),
        ("POST", "/v0/items/{id}/edit", "workitems.items.edit"),
        ("POST", "/v0/items/{id}/reparent", "workitems.items.edit"),
        ("POST", "/v0/items/{id}/assign", "workitems.items.assign"),
        ("POST", "/v0/items/{id}/decide", "workitems.items.decide"),
        (
            "POST",
            "/v0/items/{id}/transition",
            "workitems.items.transition",
        ),
        ("POST", "/v0/projects", "workitems.projects.create"),
        ("GET", "/v0/projects", "workitems.projects.list"),
        ("GET", "/v0/projects/{id}", "workitems.projects.get"),
        ("GET", "/v0/projects/{id}/items", "workitems.projects.items"),
        ("POST", "/v0/projects/{id}/edit", "workitems.projects.edit"),
        (
            "POST",
            "/v0/projects/{id}/archive",
            "workitems.projects.archive",
        ),
        (
            "POST",
            "/v0/projects/{id}/restore",
            "workitems.projects.restore",
        ),
        (
            "POST",
            "/v0/projects/{id}/members",
            "workitems.projects.members_add",
        ),
        (
            "POST",
            "/v0/projects/{id}/members/remove",
            "workitems.projects.members_remove",
        ),
        (
            "POST",
            "/v0/projects/{id}/repositories",
            "workitems.projects.repositories_add",
        ),
        (
            "POST",
            "/v0/projects/{id}/repositories/remove",
            "workitems.projects.repositories_remove",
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
        assert_eq!(contracts.len(), 18, "the eighteen v0 routes");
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
            find("workitems.items.get").resource.selector,
            aioverload_iam::guard::ResourceSelector::PathParam {
                name: "id".to_string()
            }
        );
        assert_eq!(find("workitems.items.get").resource.kind, "WorkItem");
        // any authenticated principal may create — empty conditions
        assert!(!find("workitems.items.create").who.self_resource);
        assert_eq!(
            find("workitems.items.create").who.roles,
            Vec::<String>::new()
        );
        // the per-item routes gate on the resolved owner
        for gated in [
            "workitems.items.get",
            "workitems.items.edit",
            "workitems.items.assign",
            "workitems.items.decide",
            "workitems.items.transition",
        ] {
            assert!(find(gated).who.owner, "{gated} gates on the owner");
        }
        // the Project v1 members amendment (ADR-0029 §4, R0): the filed-item
        // operational routes admit the filing project's members beside the
        // reporter and the org-admin; the edit (and the reparent, which
        // shares its action) stays memberless — members operate filed
        // items, they do not reshape them. The create stays armless (the
        // ops membership predicate gates it, the B1 precedent).
        for members_gated in [
            "workitems.items.get",
            "workitems.items.assign",
            "workitems.items.decide",
            "workitems.items.transition",
        ] {
            let who = &find(members_gated).who;
            assert!(who.members, "{members_gated} gates on the members");
            assert_eq!(
                who.roles,
                vec!["org-admin".to_string()],
                "{members_gated} keeps the org-admin arm"
            );
        }
        let edit = &find("workitems.items.edit").who;
        assert!(
            !edit.members,
            "workitems.items.edit carries no members arm — members do not reshape items"
        );
        assert_eq!(edit.roles, vec!["org-admin".to_string()]);
        // the project routes (ADR-0029 §8): the create/list collections
        // stay armless (signed-in; the list scopes rows in SQL), the
        // per-project reads gate on owner ∨ members ∨ org-admin, the
        // mutations on owner ∨ org-admin — the members arm is LIVE from
        // M3, exactly as the ADR's matrix declares
        assert_eq!(find("workitems.projects.get").resource.kind, "Project");
        for armless in ["workitems.projects.create", "workitems.projects.list"] {
            assert!(!find(armless).who.owner, "{armless} carries no owner arm");
            assert!(
                !find(armless).who.members,
                "{armless} carries no members arm"
            );
            assert!(
                find(armless).who.roles.is_empty(),
                "{armless} carries no roles"
            );
        }
        for members_gated in ["workitems.projects.get", "workitems.projects.items"] {
            let who = &find(members_gated).who;
            assert!(who.owner, "{members_gated} gates on the owner");
            assert!(who.members, "{members_gated} gates on the members");
            assert_eq!(who.roles, vec!["org-admin".to_string()]);
        }
        for owner_gated in [
            "workitems.projects.edit",
            "workitems.projects.archive",
            "workitems.projects.restore",
            "workitems.projects.members_add",
            "workitems.projects.members_remove",
            "workitems.projects.repositories_add",
            "workitems.projects.repositories_remove",
        ] {
            let who = &find(owner_gated).who;
            assert!(who.owner, "{owner_gated} gates on the owner");
            assert!(
                !who.members,
                "{owner_gated} carries no members arm — members do not manage"
            );
            assert_eq!(who.roles, vec!["org-admin".to_string()]);
        }
    }

    /// The committed baseline lives at `contracts/openapi.json`; regenerate
    /// with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_baseline_matches_the_code() -> SharedResult<()> {
        let root = workspace_root();
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            write_baseline(&root)?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(root.join(BASELINE_PATH)).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                BASELINE_PATH
            )
        })?;
        let generated = serde_json::to_string_pretty(&api_doc_json()?)?;
        assert_eq!(
            committed, generated,
            "the committed OpenAPI baseline drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }
}
