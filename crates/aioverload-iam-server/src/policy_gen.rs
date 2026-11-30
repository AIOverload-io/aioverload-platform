//! Policies from contracts: the generator that turns every service's declared
//! route contracts into the Cedar schema and the baseline policies.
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
//! Today the generator runs over this service's own document
//! ([`crate::openapi::contracts`]); it is a registry by design — the
//! configuration lists OpenAPI sources, and other services' contracts feed
//! the same schema as they appear.
//!
//! The generated artifacts are committed contracts, diffed by CI:
//! `contracts/cedar/schema.json` and `contracts/cedar/baseline.cedar`
//! (`UPDATE_CONTRACTS=1 cargo test` regenerates). At boot they are synced
//! into Postgres as data — hot-reloadable without a release, deny by
//! default all along.

use std::collections::BTreeMap;
use std::path::Path;

use aioverload_iam::authorizer::NAMESPACE;
use aioverload_iam::guard::{Access, RouteContract};
use aioverload_iam::policy::PolicyText;
use aioverload_shared::SharedResult;
use serde_json::{Value, json};

use crate::db::Store;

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

/// Generates the Cedar schema and the baseline policies from route contracts.
///
/// # Errors
///
/// Returns an error when a contract is malformed (empty action or resource
/// kind, an access mode without a known policy shape).
pub fn generate(contracts: &[RouteContract]) -> SharedResult<GeneratedContracts> {
    // Sorted resource kinds, one Cedar entity type each — and which of
    // them carry owner-gated routes, so their entity type declares the
    // `owner` attribute the generated policies reference.
    let mut resource_kinds: BTreeMap<String, bool> = BTreeMap::new();
    for contract in contracts {
        if contract.action.is_empty() || contract.resource.kind.is_empty() {
            return Err(format!(
                "the route {} {} declares an incomplete contract",
                contract.method, contract.path
            )
            .into());
        }
        let kind = resource_kinds
            .entry(contract.resource.kind.clone())
            .or_insert(false);
        *kind = *kind || contract.who.owner;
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
    for (kind, owner_gated) in &resource_kinds {
        // The owner attribute is resolved by the owning service at decision
        // time and fed into the entity; `required: false` because the schema
        // serves non-owner routes on the same kind, and a policy referencing
        // an absent attribute fails closed.
        let mut attributes = serde_json::Map::new();
        attributes.insert("id".to_string(), json!({ "type": "String" }));
        if *owner_gated {
            attributes.insert(
                "owner".to_string(),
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

/// Syncs the generated contracts into the store as data: the schema row and
/// the generated policy rows, dropping stale generated policies; manual
/// policies are never touched.
///
/// # Errors
///
/// Returns an error when any write fails.
pub async fn sync_to_store(store: &Store, generated: &GeneratedContracts) -> SharedResult<()> {
    store.put_cedar_schema(&generated.schema).await?;
    let keep: Vec<String> = generated.policies.iter().map(|p| p.id.clone()).collect();
    for policy in &generated.policies {
        store
            .put_cedar_policy(&policy.id, &policy.cedar, true)
            .await?;
    }
    store.delete_stale_generated_policies(&keep).await?;
    Ok(())
}

/// Loads the policy data back from the store, for the hot reload loop.
///
/// # Errors
///
/// Returns an error when the schema or the policies cannot be loaded, or no
/// schema was ever generated.
pub async fn load_from_store(store: &Store) -> SharedResult<(Value, Vec<PolicyText>)> {
    let schema = store
        .cedar_schema()
        .await?
        .ok_or_else(|| "no cedar schema was generated yet".to_string())?;
    let policies = store
        .cedar_policies()
        .await?
        .into_iter()
        .map(|row| PolicyText {
            id: row.id,
            cedar: row.policy_text,
        })
        .collect();
    Ok((schema, policies))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aioverload_iam::guard::{ResourceSelector, ResourceSpec, Who};

    /// Where the committed contracts live.
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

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
            },
        }
    }

    #[test]
    fn the_document_generates_a_schema_and_ten_policies() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        // one action per contract, one policy per signed-in contract
        let actions = generated.schema[NAMESPACE]["actions"]
            .as_object()
            .expect("the actions section is an object");
        assert_eq!(actions.len(), 10);
        assert_eq!(generated.policies.len(), 9, "the exchange is public");

        // The delegation read is owner-gated: its kind declares the owner
        // attribute and its policy carries the owner clause.
        let delegation = generated.schema[NAMESPACE]["entityTypes"]["Delegation"]
            .as_object()
            .expect("the Delegation entity type");
        let shape = delegation["shape"]["attributes"]
            .as_object()
            .expect("the Delegation shape");
        assert!(
            shape.contains_key("owner"),
            "owner-gated kinds declare the owner attribute: {delegation:?}"
        );
        let read = generated
            .policies
            .iter()
            .find(|policy| policy.id == "iam.delegation.read")
            .expect("the delegation read policy");
        assert!(
            read.cedar.contains("resource.owner.contains(principal.id)"),
            "the owner clause gates on the resolved owners: {read:?}"
        );
        Ok(())
    }

    #[test]
    fn generated_policies_are_valid_cedar() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        for policy in &generated.policies {
            let parsed = cedar_policy::Policy::parse(
                Some(cedar_policy::PolicyId::new(policy.id.as_str())),
                &policy.cedar,
            )
            .map_err(|e| format!("the generated policy `{}` is invalid: {e}", policy.id))?;
            assert_eq!(parsed.id().to_string(), policy.id);
        }
        Ok(())
    }

    #[test]
    fn the_generated_schema_parses_as_a_cedar_schema() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        cedar_policy::Schema::from_json_value(generated.schema)
            .map_err(|e| format!("the generated schema is invalid: {e}"))?;
        Ok(())
    }

    #[test]
    fn the_whole_contract_loads_into_a_policy_store() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        let store = aioverload_iam::policy::PolicyStore::new();
        store.reload(&generated.schema, &generated.policies)?;
        assert_eq!(store.snapshot().policy_count(), 9);
        Ok(())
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

    #[test]
    fn generation_is_deterministic() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let first = generate(&contracts)?;
        let second = generate(&contracts)?;
        assert_eq!(first.schema, second.schema);
        assert_eq!(first.policies, second.policies);
        Ok(())
    }

    /// The drift gate: the committed Cedar contracts must match what the
    /// routes declare. Regenerate after an intentional change with
    /// `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn committed_cedar_contracts_match_the_routes() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        let root = workspace_root();
        let dir = root.join(CONTRACTS_DIR);
        let schema_path = dir.join(SCHEMA_FILE);
        let baseline_path = dir.join(BASELINE_FILE);

        if std::env::var("UPDATE_CONTRACTS").as_deref() == Ok("1") {
            write_contracts(&root, &generated)?;
            return Ok(());
        }

        let committed_schema = std::fs::read_to_string(&schema_path).map_err(|e| {
            format!(
                "no committed schema at `{}` (run UPDATE_CONTRACTS=1 cargo test): {e}",
                schema_path.display()
            )
        })?;
        let generated_schema = serde_json::to_string_pretty(&generated.schema)
            .map_err(|e| format!("failed to serialize the schema: {e}"))?;
        if committed_schema.trim_end() != generated_schema {
            return Err(
                "the generated Cedar schema drifted from the committed baseline; regenerate with UPDATE_CONTRACTS=1 cargo test and review the diff"
                    .into(),
            );
        }

        let committed_baseline = std::fs::read_to_string(&baseline_path).map_err(|e| {
            format!(
                "no committed baseline at `{}` (run UPDATE_CONTRACTS=1 cargo test): {e}",
                baseline_path.display()
            )
        })?;
        let generated_baseline = render_baseline(&generated.policies);
        if committed_baseline != generated_baseline {
            return Err(
                "the generated baseline policies drifted from the committed file; regenerate with UPDATE_CONTRACTS=1 cargo test and review the diff"
                    .into(),
            );
        }
        Ok(())
    }
}
