//! Policies from contracts: the generator that turns every service's
//! declared route contracts into the Cedar schema and the baseline
//! policies.
//!
//! Authorization rules describe *who may do what on which resource, with
//! whom*, and they are generated, not hand-written: each route's
//! `x-aioverload-contract` (carried by the OpenAPI annotation) becomes
//!
//! - one **action** in the Cedar schema, typed with its principal kinds,
//!   resource type and the request context (the on-behalf-of actor, the
//!   origin, the method and path), and
//! - one **baseline policy** encoding the contract's `who` — the roles that
//!   grant access, and whether the principal may act on itself.
//!
//! Every guarded service runs the same generator over its own contracts —
//! routes and tool catalogs alike — so the whole platform shares one
//! vocabulary. The generated artifacts are committed contracts, diffed by
//! CI: `contracts/cedar/schema.json` and `contracts/cedar/baseline.cedar`
//! (`UPDATE_CONTRACTS=1 cargo test` regenerates). The deployable IAM
//! additionally syncs them into Postgres as data — hot-reloadable without
//! a release, deny by default all along — through
//! `aioverload_iam_server::policy_gen::{sync_to_store, load_from_store}`,
//! which re-export this module's surface.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use crate::SharedResult;
use crate::authorizer::NAMESPACE;
use crate::guard::{Access, RouteContract};
use crate::policy::PolicyText;

/// Where the committed Cedar contracts live, relative to the workspace root.
pub const CONTRACTS_DIR: &str = "contracts/cedar";

/// The name of the schema file in [`CONTRACTS_DIR`].
pub const SCHEMA_FILE: &str = "schema.json";

/// The name of the baseline policies file in [`CONTRACTS_DIR`].
pub const BASELINE_FILE: &str = "baseline.cedar";

/// The generated contracts of one run: the Cedar schema and the baseline
/// policies.
#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedContracts {
    /// The Cedar schema as JSON (namespace `AiOverload`).
    pub schema: Value,
    /// The baseline policies, one per signed-in contract.
    pub policies: Vec<PolicyText>,
}

/// The `who` attribute arms the routes of one resource kind use, so its
/// entity type declares exactly the attributes the generated policies
/// reference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AttributeArms {
    /// The kind carries at least one `who.owner` route.
    owner: bool,
    /// The kind carries at least one `who.members` route.
    members: bool,
}

/// Generates the Cedar schema and the baseline policies from route contracts.
///
/// # Errors
///
/// Returns an error when a contract is malformed (empty action or resource
/// kind, an access mode without a known policy shape).
pub fn generate(contracts: &[RouteContract]) -> SharedResult<GeneratedContracts> {
    // Sorted resource kinds, one Cedar entity type each — and which of them
    // carry owner- or member-gated routes, so their entity type declares the
    // `owner` / `members` attributes the generated policies reference.
    let mut resource_kinds: BTreeMap<String, AttributeArms> = BTreeMap::new();
    for contract in contracts {
        if contract.action.is_empty() || contract.resource.kind.is_empty() {
            return Err(format!(
                "the route {} {} declares an incomplete contract",
                contract.method, contract.path
            )
            .into());
        }
        let arms = resource_kinds
            .entry(contract.resource.kind.clone())
            .or_default();
        arms.owner |= contract.who.owner;
        arms.members |= contract.who.members;
    }

    let request_context = json!({
        "type": "Record",
        "attributes": {
            "actor_id": { "type": "String" },
            "actor_kind": { "type": "String" },
            "source": { "type": "String" },
            "method": { "type": "String" },
            "path": { "type": "String" }
        }
    });

    let mut entity_types = serde_json::Map::new();
    for kind in ["Human", "Machine", "Agent"] {
        entity_types.insert(
            kind.to_string(),
            json!({
                "shape": {
                    "type": "Record",
                    "attributes": {
                        "id": { "type": "String" },
                        "name": { "type": "String" },
                        "kind": { "type": "String" },
                        "roles": { "type": "Set", "element": { "type": "String" } },
                        "scopes": { "type": "Set", "element": { "type": "String" } },
                        "disabled": { "type": "Boolean" },
                        "delegator_id": { "type": "String", "required": false }
                    }
                }
            }),
        );
    }
    for (kind, arms) in &resource_kinds {
        // The `owner` and `members` attributes are resolved by the owning
        // service at decision time and fed into the entity; `required:
        // false` because the schema serves non-gated routes on the same
        // kind, and a policy referencing an absent attribute fails closed.
        let mut attributes = serde_json::Map::new();
        attributes.insert("id".to_string(), json!({ "type": "String" }));
        if arms.owner {
            attributes.insert(
                "owner".to_string(),
                json!({
                    "type": "Set",
                    "element": { "type": "String" },
                    "required": false
                }),
            );
        }
        if arms.members {
            attributes.insert(
                "members".to_string(),
                json!({
                    "type": "Set",
                    "element": { "type": "String" },
                    "required": false
                }),
            );
        }
        entity_types.insert(
            kind.clone(),
            json!({
                "shape": {
                    "type": "Record",
                    "attributes": Value::Object(attributes)
                }
            }),
        );
    }

    let mut actions = serde_json::Map::new();
    let mut policies: BTreeMap<String, PolicyText> = BTreeMap::new();
    for contract in contracts {
        actions.insert(
            contract.action.clone(),
            json!({
                "appliesTo": {
                    "principalTypes": ["Human", "Machine", "Agent"],
                    "resourceTypes": [contract.resource.kind],
                    "context": { "type": "RequestContext" }
                }
            }),
        );
        if contract.access != Access::SignedIn {
            continue;
        }
        policies.insert(
            contract.action.clone(),
            PolicyText {
                id: contract.action.clone(),
                cedar: baseline_policy(contract),
            },
        );
    }

    let schema = json!({
        NAMESPACE: {
            "commonTypes": {
                "RequestContext": request_context,
            },
            "entityTypes": Value::Object(entity_types),
            "actions": Value::Object(actions),
        }
    });

    Ok(GeneratedContracts {
        schema,
        policies: policies.into_values().collect(),
    })
}

/// Renders one contract's baseline policy: the `who` of the contract as a
/// Cedar condition.
fn baseline_policy(contract: &RouteContract) -> String {
    let mut conditions: Vec<String> = Vec::new();
    if !contract.who.roles.is_empty() {
        let roles = contract
            .who
            .roles
            .iter()
            .map(|role| format!("principal.roles.contains({role:?})"))
            .collect::<Vec<_>>()
            .join(" || ");
        conditions.push(roles);
    }
    if contract.who.self_resource {
        conditions.push("resource.id == principal.id".to_string());
    }
    if contract.who.owner {
        // The resource owners — resolved by the owning service's attribute
        // resolver, never from client input — may act.
        conditions.push("resource.owner.contains(principal.id)".to_string());
    }
    if contract.who.members {
        // The resource members — resolved beside the owners by the owning
        // service's attribute resolver, never from client input — may act.
        conditions.push("resource.members.contains(principal.id)".to_string());
    }
    let target = format!(
        "principal,\n    action == {NAMESPACE}::Action::\"{}\",\n    resource is {NAMESPACE}::{}",
        contract.action, contract.resource.kind
    );
    if conditions.is_empty() {
        // A contract with no `who` conditions: any authenticated principal
        // that reaches the route is allowed (the guard already proved the
        // identity and the route shape).
        format!("permit({target});")
    } else {
        format!("permit({target})\nwhen {{ {} }};", conditions.join(" || "))
    }
}

/// Renders the baseline policies as one Cedar source file, readable and
/// diffable, with `@id` annotations for humans.
#[must_use]
pub fn render_baseline(policies: &[PolicyText]) -> String {
    policies
        .iter()
        .map(|policy| {
            format!(
                "// {}\n@id(\"{}\")\n{}\n",
                policy.id, policy.id, policy.cedar
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Writes the committed Cedar contracts: `schema.json` and `baseline.cedar`.
///
/// # Errors
///
/// Returns an error when a file cannot be written.
pub fn write_contracts(workspace_root: &Path, generated: &GeneratedContracts) -> SharedResult<()> {
    let dir = workspace_root.join(CONTRACTS_DIR);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create `{}`: {e}", dir.display()))?;
    let schema_path = dir.join(SCHEMA_FILE);
    let schema_json = serde_json::to_string_pretty(&generated.schema)
        .map_err(|e| format!("failed to serialize the schema: {e}"))?;
    std::fs::write(&schema_path, format!("{schema_json}\n"))
        .map_err(|e| format!("failed to write `{}`: {e}", schema_path.display()))?;
    let baseline_path = dir.join(BASELINE_FILE);
    std::fs::write(&baseline_path, render_baseline(&generated.policies))
        .map_err(|e| format!("failed to write `{}`: {e}", baseline_path.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{ResourceSelector, ResourceSpec, Who};

    fn contract(action: &str, kind: &str, roles: &[&str], self_resource: bool) -> RouteContract {
        RouteContract {
            method: "GET".to_string(),
            path: "/v0/widgets".to_string(),
            operation_id: "test".to_string(),
            action: action.to_string(),
            resource: ResourceSpec {
                kind: kind.to_string(),
                selector: ResourceSelector::Literal {
                    id: "all".to_string(),
                },
            },
            access: Access::SignedIn,
            who: Who {
                roles: roles.iter().map(|role| role.to_string()).collect(),
                self_resource,
                owner: false,
                members: false,
            },
        }
    }

    #[test]
    fn owner_conditions_render() -> SharedResult<()> {
        // An owner route with roles: admins or the resolved owners.
        let mut owned = contract("iam.env.read", "Environment", &["org-admin"], false);
        owned.who.owner = true;
        let policy = baseline_policy(&owned);
        assert!(
            policy.contains(
                "principal.roles.contains(\"org-admin\") || resource.owner.contains(principal.id)"
            ),
            "the owner clause joins the conditions: {policy}"
        );

        // An owner route with no roles: only the resolved owners may act.
        let mut owner_only = contract("iam.env.exec", "Environment", &[], false);
        owner_only.who.owner = true;
        let policy = baseline_policy(&owner_only);
        assert!(
            policy.contains("when { resource.owner.contains(principal.id) };"),
            "the owner clause is the whole condition: {policy}"
        );

        // The schema: owner-gated kinds declare the owner attribute, others
        // do not.
        let contracts = [owned, owner_only];
        let generated = generate(&[contracts[0].clone()])?;
        let entity =
            &generated.schema[NAMESPACE]["entityTypes"]["Environment"]["shape"]["attributes"];
        assert!(
            entity["owner"]["type"] == "Set",
            "the owner attribute is a set of principal ids: {entity}"
        );
        assert!(
            entity["owner"]["required"] == false,
            "the owner attribute is optional — absent attributes can only deny: {entity}"
        );
        let plain = contract("iam.widget.list", "Widget", &["org-admin"], false);
        let generated = generate(&[plain])?;
        let entity = &generated.schema[NAMESPACE]["entityTypes"]["Widget"]["shape"]["attributes"];
        assert!(
            entity
                .as_object()
                .expect("the shape")
                .get("owner")
                .is_none(),
            "kinds without owner routes carry no owner attribute: {entity}"
        );
        Ok(())
    }

    #[test]
    fn members_conditions_render() -> SharedResult<()> {
        // A members route with no roles: only the resolved members may act.
        let mut members_only = contract("iam.project.get", "Project", &[], false);
        members_only.who.members = true;
        let policy = baseline_policy(&members_only);
        assert!(
            policy.contains("when { resource.members.contains(principal.id) };"),
            "the members clause is the whole condition: {policy}"
        );

        // A members route with roles: admins or the resolved members.
        let mut with_roles = contract("iam.project.items", "Project", &["org-admin"], false);
        with_roles.who.members = true;
        let policy = baseline_policy(&with_roles);
        assert!(
            policy.contains(
                "principal.roles.contains(\"org-admin\") || resource.members.contains(principal.id)"
            ),
            "the members clause joins the conditions: {policy}"
        );

        // A mixed route: the owners and the members, beside the roles.
        let mut mixed = contract("iam.project.read", "Project", &["org-admin"], false);
        mixed.who.owner = true;
        mixed.who.members = true;
        let policy = baseline_policy(&mixed);
        assert!(
            policy.contains(
                "principal.roles.contains(\"org-admin\") || resource.owner.contains(principal.id) || resource.members.contains(principal.id)"
            ),
            "the owner and members clauses join the conditions: {policy}"
        );

        // The schema: member-gated kinds declare the members attribute,
        // owner-gated kinds do not, and ungated kinds declare neither.
        let generated = generate(&[members_only, mixed.clone(), with_roles.clone()])?;
        let project = &generated.schema[NAMESPACE]["entityTypes"]["Project"]["shape"]["attributes"];
        assert!(
            project["members"]["type"] == "Set",
            "the members attribute is a set of principal ids: {project}"
        );
        assert!(
            project["members"]["required"] == false,
            "the members attribute is optional — absent attributes can only deny: {project}"
        );
        assert!(
            project["owner"]["type"] == "Set",
            "the mixed kind declares the owner attribute too: {project}"
        );
        let mut owned = contract("iam.env.exec", "Environment", &[], false);
        owned.who.owner = true;
        let generated = generate(&[owned])?;
        let environment =
            &generated.schema[NAMESPACE]["entityTypes"]["Environment"]["shape"]["attributes"];
        assert!(
            environment
                .as_object()
                .expect("the shape")
                .get("members")
                .is_none(),
            "owner-gated kinds without members routes carry no members attribute: {environment}"
        );
        let plain = contract("iam.widget.list", "Widget", &["org-admin"], false);
        let generated = generate(&[plain])?;
        let widget = &generated.schema[NAMESPACE]["entityTypes"]["Widget"]["shape"]["attributes"];
        assert!(
            widget
                .as_object()
                .expect("the shape")
                .get("members")
                .is_none()
                && widget
                    .as_object()
                    .expect("the shape")
                    .get("owner")
                    .is_none(),
            "kinds without gated routes carry neither attribute: {widget}"
        );
        Ok(())
    }

    #[test]
    fn role_conditions_and_self_conditions_render() -> SharedResult<()> {
        let admin = contract("iam.widget.list", "Widget", &["org-admin"], false);
        let policy = baseline_policy(&admin);
        assert!(
            policy.contains("principal.roles.contains(\"org-admin\")"),
            "the role condition must render: {policy}"
        );
        assert!(
            policy.contains("resource is AiOverload::Widget"),
            "the resource type must render: {policy}"
        );

        let mine = contract("iam.widget.read", "Widget", &["org-admin"], true);
        let policy = baseline_policy(&mine);
        assert!(
            policy.contains("resource.id == principal.id"),
            "the self condition must render: {policy}"
        );

        let anyone = contract("iam.widget.create", "Widget", &[], false);
        let policy = baseline_policy(&anyone);
        assert!(
            !policy.contains("when"),
            "a contract without who-conditions has no when clause: {policy}"
        );
        Ok(())
    }

    #[test]
    fn public_contracts_get_actions_but_no_policies() -> SharedResult<()> {
        let mut contracts = vec![contract("iam.widget.list", "Widget", &["org-admin"], false)];
        contracts.push(RouteContract {
            method: "POST".to_string(),
            path: "/v0/tokens/exchange".to_string(),
            operation_id: "exchange".to_string(),
            action: "iam.token.exchange".to_string(),
            resource: ResourceSpec {
                kind: "Token".to_string(),
                selector: ResourceSelector::Caller,
            },
            access: Access::Public,
            who: Who::default(),
        });
        let generated = generate(&contracts)?;
        assert_eq!(
            generated.schema[NAMESPACE]["actions"]
                .as_object()
                .expect("actions")
                .len(),
            2
        );
        assert_eq!(generated.policies.len(), 1);
        Ok(())
    }
}
