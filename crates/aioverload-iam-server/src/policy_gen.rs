//! The deployable IAM's piece of the policy generator: syncing the
//! generated Cedar contracts into Postgres as data and loading them back
//! for the hot-reload loop.
//!
//! The generator itself — [`generate`], [`render_baseline`] and
//! [`write_contracts`] — lives in the iam library
//! ([`aioverload_iam::policy_gen`]) so every service generates its Cedar
//! artifacts from its route contracts without dragging in this store; the
//! pure surface is re-exported here under the historical path. See the
//! library module for the generator's full documentation.
//!
//! The generated artifacts are committed contracts, diffed by CI:
//! `contracts/cedar/schema.json` and `contracts/cedar/baseline.cedar`
//! (`UPDATE_CONTRACTS=1 cargo test` regenerates). At boot they are synced
//! into Postgres as data — hot-reloadable without a release, deny by
//! default all along.

use aioverload_iam::policy::PolicyText;
use aioverload_shared::SharedResult;
use serde_json::Value;

use crate::db::Store;

pub use aioverload_iam::policy_gen::{
    BASELINE_FILE, CONTRACTS_DIR, GeneratedContracts, SCHEMA_FILE, generate, render_baseline,
    write_contracts,
};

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
    use aioverload_iam::authorizer::NAMESPACE;

    /// Where the committed contracts live.
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../aioverload-iam")
    }

    #[test]
    fn the_document_generates_a_schema_and_nineteen_actions() -> SharedResult<()> {
        let contracts = crate::openapi::contracts()?;
        let generated = generate(&contracts)?;
        // one action per contract, one policy per signed-in contract
        let actions = generated.schema[NAMESPACE]["actions"]
            .as_object()
            .expect("the actions section is an object");
        assert_eq!(actions.len(), 19);
        assert_eq!(
            generated.policies.len(),
            17,
            "the exchange and the renewal are public"
        );

        // The scope assignment (F3) is the org-admin arm alone, exactly the
        // roles pattern it follows: scopes are data, never a self arm.
        let assign = generated
            .policies
            .iter()
            .find(|policy| policy.id == "iam.scope.assign")
            .expect("the scope assign policy");
        assert_eq!(
            assign.cedar,
            "permit(principal,\n    action == AiOverload::Action::\"iam.scope.assign\",\n    resource is AiOverload::Principal)\nwhen { principal.roles.contains(\"org-admin\") };",
            "the scope assignment policy is the org-admin arm alone"
        );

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
        // The revocation is owner-gated too: the delegator (or an org
        // admin) cuts the delegation; the handler narrows the agent out.
        let revoke = generated
            .policies
            .iter()
            .find(|policy| policy.id == "iam.delegation.revoke")
            .expect("the delegation revoke policy");
        assert!(
            revoke.cedar.contains(
                "principal.roles.contains(\"org-admin\") || resource.owner.contains(principal.id)"
            ),
            "the revoke policy joins the admin and owner arms: {revoke:?}"
        );

        // The deployment credential revoke is owner-gated with the service
        // arm: the binding's owner (the d2 delegator), an org admin, or the
        // least-privilege deployment provisioner (ADR-0021).
        let credential = generated.schema[NAMESPACE]["entityTypes"]["DeploymentCredential"]
            .as_object()
            .expect("the DeploymentCredential entity type");
        assert!(
            credential["shape"]["attributes"]
                .as_object()
                .expect("the DeploymentCredential shape")
                .contains_key("owner"),
            "the binding kind declares the owner attribute: {credential:?}"
        );
        let revoke = generated
            .policies
            .iter()
            .find(|policy| policy.id == "iam.deployment_credential.revoke")
            .expect("the credential revoke policy");
        assert!(
            revoke
                .cedar
                .contains("principal.roles.contains(\"deployment-provisioner\")")
                && revoke
                    .cedar
                    .contains("resource.owner.contains(principal.id)"),
            "the revoke policy joins the service, admin and owner arms: {revoke:?}"
        );
        // The renewal is public: an action, never a policy.
        assert!(
            generated
                .policies
                .iter()
                .all(|policy| policy.id != "iam.deployment_credential.renew"),
            "the possession-proved renewal has no Cedar policy"
        );

        // The api key revocation (F1) is owner-gated beside the admin arm:
        // the key's principal — resolved from this service's own store — or
        // an org admin cuts the credential.
        let api_key = generated.schema[NAMESPACE]["entityTypes"]["ApiKey"]
            .as_object()
            .expect("the ApiKey entity type");
        assert!(
            api_key["shape"]["attributes"]
                .as_object()
                .expect("the ApiKey shape")
                .contains_key("owner"),
            "owner-gated kinds declare the owner attribute: {api_key:?}"
        );
        let revoke = generated
            .policies
            .iter()
            .find(|policy| policy.id == "iam.apikey.revoke")
            .expect("the api key revoke policy");
        assert!(
            revoke.cedar.contains(
                "principal.roles.contains(\"org-admin\") || resource.owner.contains(principal.id)"
            ),
            "the api key revoke policy joins the admin and owner arms: {revoke:?}"
        );

        // The principal lifecycle routes (F2) are the org-admin arm alone:
        // the self arm stays off the contract — the disable's no-self rule
        // and the last-admin guard live in the handler, where the refusal
        // can be answered `409` and audited.
        for action in ["iam.principal.disable", "iam.principal.enable"] {
            let policy = generated
                .policies
                .iter()
                .find(|policy| policy.id == action)
                .unwrap_or_else(|| panic!("the {action} policy"));
            assert_eq!(
                policy.cedar,
                format!(
                    "permit(principal,\n    action == AiOverload::Action::\"{action}\",\n    resource is AiOverload::Principal)\nwhen {{ principal.roles.contains(\"org-admin\") }};"
                ),
                "the lifecycle policy is the org-admin arm alone"
            );
        }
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
        assert_eq!(store.snapshot().policy_count(), 17);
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
