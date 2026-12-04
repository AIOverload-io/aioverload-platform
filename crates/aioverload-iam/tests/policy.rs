//! Cedar policy matrices against the committed contracts generated from the
//! route declarations: every allow, every default deny, delegation subsets,
//! revocation and hot reload.
//!
//! The schema and baseline policies are the *committed* artifacts under
//! `contracts/cedar/` — the same data the service loads into Postgres — so
//! these tests exercise the real authorization surface, not a fixture.

use std::collections::BTreeSet;
use std::sync::Arc;

use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::policy::{PolicyStore, PolicyText};
use aioverload_iam::principal::{Actor, Principal, PrincipalKind};
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The crate root: the committed contracts moved into this crate with
/// the monorepo flatten (ADR-0024 Round B), so no `..` anymore.
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Loads the committed Cedar contracts: the schema JSON and the baseline
/// policies split back into their `@id`-annotated units.
fn committed_contracts() -> TestResult<(serde_json::Value, Vec<PolicyText>)> {
    let root = workspace_root();
    let schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        root.join("contracts/cedar/schema.json"),
    )?)?;
    let baseline = std::fs::read_to_string(root.join("contracts/cedar/baseline.cedar"))?;
    let mut policies = Vec::new();
    for block in baseline.split("\n\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        // each block: // id \n @id("id") \n permit(...)
        let id = trimmed
            .lines()
            .find_map(|line| {
                line.strip_prefix("@id(\"")?
                    .strip_suffix("\")")?
                    .parse::<String>()
                    .ok()
            })
            .ok_or_else(|| format!("a baseline block misses its @id: {trimmed}"))?;
        policies.push(PolicyText {
            id,
            cedar: trimmed.lines().skip(2).collect::<Vec<_>>().join("\n"),
        });
    }
    Ok((schema, policies))
}

/// A store loaded with the committed contracts, plus its generation.
fn committed_store() -> TestResult<(Arc<PolicyStore>, u64)> {
    let store = Arc::new(PolicyStore::new());
    let (schema, policies) = committed_contracts()?;
    store.reload(&schema, &policies)?;
    let generation = store.snapshot().generation();
    Ok((store, generation))
}

/// A principal with the given roles and scopes.
fn principal(kind: PrincipalKind, roles: &[&str], scopes: &[&str]) -> Principal {
    let mut principal = Principal::new(Uuid::now_v7(), kind, "tester");
    principal.roles = roles.iter().map(|role| role.to_string()).collect();
    principal.scopes = scopes.iter().map(|scope| scope.to_string()).collect();
    principal
}

/// Asserts a decision is allowed.
fn assert_allowed(decision: &aioverload_iam::authorizer::Decision, label: &str) {
    assert!(
        decision.allowed,
        "{label} must be allowed, denied because: {}",
        decision.reason
    );
}

/// Asserts a decision is denied.
fn assert_denied(decision: &aioverload_iam::authorizer::Decision, label: &str) {
    assert!(
        !decision.allowed,
        "{label} must be denied, allowed by: {}",
        decision.reason
    );
}

#[tokio::test]
async fn org_admins_may_run_every_admin_action() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    let context = AuthContext {
        method: "GET".to_string(),
        path: "/v0/principals".to_string(),
        ..AuthContext::default()
    };

    for (action, resource) in [
        ("iam.principal.list", Resource::new("Principal", "all")),
        ("iam.principal.create", Resource::new("Principal", "new")),
        (
            "iam.principal.read",
            Resource::new("Principal", Uuid::now_v7().to_string()),
        ),
        (
            "iam.role.assign",
            Resource::new("Principal", Uuid::now_v7().to_string()),
        ),
        ("iam.apikey.create", Resource::new("ApiKey", "new")),
        ("iam.audit.query", Resource::new("Audit", "iam")),
    ] {
        let decision = authorizer
            .authorize(&admin, action, &resource, &context)
            .await;
        assert_allowed(&decision, action);
    }
    Ok(())
}

#[tokio::test]
async fn non_admins_are_denied_every_admin_action() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let user = principal(PrincipalKind::Human, &["operator"], &[]);
    let context = AuthContext::default();
    for (action, resource) in [
        ("iam.principal.list", Resource::new("Principal", "all")),
        ("iam.principal.create", Resource::new("Principal", "new")),
        (
            "iam.principal.read",
            Resource::new("Principal", Uuid::now_v7().to_string()),
        ),
        (
            "iam.role.assign",
            Resource::new("Principal", Uuid::now_v7().to_string()),
        ),
        ("iam.apikey.create", Resource::new("ApiKey", "new")),
        ("iam.audit.query", Resource::new("Audit", "iam")),
    ] {
        let decision = authorizer
            .authorize(&user, action, &resource, &context)
            .await;
        assert_denied(&decision, action);
    }
    Ok(())
}

#[tokio::test]
async fn deny_by_default_on_an_empty_store() -> TestResult {
    let authorizer = Authorizer::new(Arc::new(PolicyStore::new()));
    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    let decision = authorizer
        .authorize(
            &admin,
            "iam.principal.list",
            &Resource::new("Principal", "all"),
            &AuthContext::default(),
        )
        .await;
    assert_denied(&decision, "a fresh store denies even org-admins");
    Ok(())
}

#[tokio::test]
async fn deny_for_undeclared_actions_and_resources() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    for (action, resource) in [
        ("iam.principal.delete", Resource::new("Principal", "all")),
        ("iam.audit.query", Resource::new("Vault", "iam")),
    ] {
        let decision = authorizer
            .authorize(&admin, action, &resource, &AuthContext::default())
            .await;
        assert_denied(&decision, action);
    }
    Ok(())
}

#[tokio::test]
async fn a_principal_may_read_itself_but_not_others() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let user_id = Uuid::now_v7();
    let mut user = principal(PrincipalKind::Human, &["operator"], &[]);
    user.id = user_id;

    let self_decision = authorizer
        .authorize(
            &user,
            "iam.principal.read",
            &Resource::new("Principal", user_id.to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(&self_decision, "a principal may read itself");

    let other_decision = authorizer
        .authorize(
            &user,
            "iam.principal.read",
            &Resource::new("Principal", Uuid::now_v7().to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_denied(&other_decision, "a principal may not read others");
    Ok(())
}

#[tokio::test]
async fn any_principal_may_delegate_only_its_own_authority() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);

    // A user with scopes, no roles at all.
    let user_id = Uuid::now_v7();
    let mut user = principal(
        PrincipalKind::Human,
        &[],
        &["events.sandbox", "events.agent"],
    );
    user.id = user_id;

    // Delegating one's own authority: the resource is the caller itself.
    let own = authorizer
        .authorize(
            &user,
            "iam.delegation.create",
            &Resource::new("Delegation", user_id.to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(&own, "any principal may delegate a subset of itself");

    // Delegating someone else's: denied.
    let other = authorizer
        .authorize(
            &user,
            "iam.delegation.create",
            &Resource::new("Delegation", Uuid::now_v7().to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_denied(
        &other,
        "a delegation may only be minted for one's own authority",
    );

    // Agents delegate onward the same way: the Cedar policy lets any
    // principal reach the delegation action for its own authority; the
    // strictly-smaller gate bites at mint time (validate_delegation_scopes).
    let mut agent = principal(PrincipalKind::Agent, &[], &["events.sandbox"]);
    agent.on_behalf_of = Some(Actor {
        id: user_id,
        kind: PrincipalKind::Human,
        delegation_id: Some(Uuid::now_v7()),
    });
    let onward = authorizer
        .authorize(
            &agent,
            "iam.delegation.create",
            &Resource::new("Delegation", agent.id.to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(
        &onward,
        "an agent may attempt to delegate its own authority onward",
    );
    Ok(())
}

#[tokio::test]
async fn nats_credentials_minting_is_admin_or_self() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);

    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    let for_other = authorizer
        .authorize(
            &admin,
            "iam.nats.mint",
            &Resource::new("NatsCredentials", Uuid::now_v7().to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(&for_other, "an org-admin may mint for any principal");

    let service_id = Uuid::now_v7();
    let mut service = principal(PrincipalKind::Machine, &["service"], &["events.audit"]);
    service.id = service_id;
    let for_self = authorizer
        .authorize(
            &service,
            "iam.nats.mint",
            &Resource::new("NatsCredentials", service_id.to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(&for_self, "a service may mint for its own principal");

    let for_another = authorizer
        .authorize(
            &service,
            "iam.nats.mint",
            &Resource::new("NatsCredentials", Uuid::now_v7().to_string()),
            &AuthContext::default(),
        )
        .await;
    assert_denied(&for_another, "a non-admin may not mint for others");
    Ok(())
}

#[tokio::test]
async fn revocation_takes_effect_through_fresh_roles() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let mut ex_admin = principal(PrincipalKind::Human, &["org-admin"], &[]);

    let before = authorizer
        .authorize(
            &ex_admin,
            "iam.principal.list",
            &Resource::new("Principal", "all"),
            &AuthContext::default(),
        )
        .await;
    assert_allowed(&before, "the admin may list");

    // The revocation: the role is pulled. Fresh data — the next decision sees
    // it, exactly like the store reloads roles per request.
    ex_admin.roles = BTreeSet::new();

    let after = authorizer
        .authorize(
            &ex_admin,
            "iam.principal.list",
            &Resource::new("Principal", "all"),
            &AuthContext::default(),
        )
        .await;
    assert_denied(&after, "a revoked role denies the very next decision");
    Ok(())
}

#[tokio::test]
async fn disabled_principals_are_denied_everything() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let mut admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    admin.disabled = true;
    let decision = authorizer
        .authorize(
            &admin,
            "iam.principal.list",
            &Resource::new("Principal", "all"),
            &AuthContext::default(),
        )
        .await;
    assert_denied(&decision, "a disabled principal is denied everywhere");
    Ok(())
}

#[tokio::test]
async fn hot_reload_swaps_the_policy_set_atomically() -> TestResult {
    let (store, generation) = committed_store()?;
    let authorizer = Authorizer::new(store.clone());
    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    let context = AuthContext::default();
    let list = Resource::new("Principal", "all");

    assert_allowed(
        &authorizer
            .authorize(&admin, "iam.principal.list", &list, &context)
            .await,
        "the baseline allows",
    );

    // Reload to an empty set: everything denies.
    let schema = serde_json::json!({
        "AiOverload": {
            "commonTypes": { "RequestContext": { "type": "Record", "attributes": {
                "actor_id": {"type": "String"}, "actor_kind": {"type": "String"},
                "source": {"type": "String"}, "method": {"type": "String"},
                "path": {"type": "String"} } } },
            "entityTypes": {
                "Human": { "shape": { "type": "Record", "attributes": {
                    "id": {"type": "String"}, "name": {"type": "String"}, "kind": {"type": "String"},
                    "roles": {"type": "Set", "element": {"type": "String"}},
                    "scopes": {"type": "Set", "element": {"type": "String"}},
                    "disabled": {"type": "Boolean"} } } },
                "Principal": { "shape": { "type": "Record", "attributes": {"id": {"type": "String"}} } }
            },
            "actions": {
                "iam.principal.list": { "appliesTo": {
                    "principalTypes": ["Human"],
                    "resourceTypes": ["Principal"],
                    "context": {"type": "RequestContext"} } }
            }
        }
    });
    store.reload(&schema, &[])?;
    assert!(
        store.snapshot().generation() > generation,
        "the reload advanced the generation"
    );
    assert_denied(
        &authorizer
            .authorize(&admin, "iam.principal.list", &list, &context)
            .await,
        "an empty reload denies what the baseline allowed",
    );

    // Reload back to the committed contracts: allowed again.
    let (committed_schema, committed_policies) = committed_contracts()?;
    store.reload(&committed_schema, &committed_policies)?;
    assert_allowed(
        &authorizer
            .authorize(&admin, "iam.principal.list", &list, &context)
            .await,
        "reloading the baseline allows again",
    );

    // A broken reload keeps the last good set.
    let broken = store
        .reload(
            &committed_schema,
            &[PolicyText {
                id: "broken".to_string(),
                cedar: "not cedar;".to_string(),
            }],
        )
        .expect_err("a broken policy must fail the reload");
    assert!(
        broken.to_string().contains("invalid"),
        "the error names the broken policy: {broken}"
    );
    assert_allowed(
        &authorizer
            .authorize(&admin, "iam.principal.list", &list, &context)
            .await,
        "a failed reload keeps the last good snapshot",
    );
    Ok(())
}

#[tokio::test]
async fn the_delegation_chain_rides_the_context() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let user_id = Uuid::now_v7();
    let mut agent = principal(PrincipalKind::Agent, &[], &["events.sandbox"]);
    agent.on_behalf_of = Some(Actor {
        id: user_id,
        kind: PrincipalKind::Human,
        delegation_id: Some(Uuid::now_v7()),
    });

    let context = AuthContext {
        actor: agent.on_behalf_of.clone(),
        ..AuthContext::default()
    };

    let decision = authorizer
        .authorize(
            &agent,
            "iam.nats.mint",
            &Resource::new("NatsCredentials", agent.id.to_string()),
            &context,
        )
        .await;
    assert_allowed(&decision, "an agent may mint credentials for itself");

    // The context records the actor — the "with whom" of the decision.
    assert_eq!(
        context
            .actor
            .as_ref()
            .map(|actor| actor.id.to_string())
            .as_deref(),
        Some(user_id.to_string().as_str())
    );
    Ok(())
}

#[tokio::test]
async fn strictly_smaller_delegations_are_enforced_as_proper_subsets() -> TestResult {
    let delegator: BTreeSet<String> = ["events.sandbox", "events.agent"]
        .iter()
        .map(|scope| scope.to_string())
        .collect();

    // A proper subset is fine.
    let subset: BTreeSet<String> = ["events.sandbox"].iter().map(|s| s.to_string()).collect();
    aioverload_iam::principal::validate_delegation_scopes(&delegator, &subset)?;

    // Equal sets, supersets and unknown scopes are all rejected.
    let equal = delegator.clone();
    assert!(aioverload_iam::principal::validate_delegation_scopes(&delegator, &equal).is_err());
    let superset: BTreeSet<String> = ["events.sandbox", "events.agent", "events.run"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(aioverload_iam::principal::validate_delegation_scopes(&delegator, &superset).is_err());
    let unknown: BTreeSet<String> = ["not.a.scope"].iter().map(|s| s.to_string()).collect();
    assert!(aioverload_iam::principal::validate_delegation_scopes(&delegator, &unknown).is_err());
    Ok(())
}

#[tokio::test]
async fn the_delegation_read_gates_on_the_resolved_owners() -> TestResult {
    let (store, _) = committed_store()?;
    let authorizer = Authorizer::new(store);
    let context = AuthContext::default();

    // The two parties — role-less — plus an admin and a bystander.
    let delegator = principal(PrincipalKind::Human, &[], &[]);
    let agent = principal(PrincipalKind::Agent, &[], &[]);
    let admin = principal(PrincipalKind::Human, &["org-admin"], &[]);
    let third = principal(PrincipalKind::Human, &[], &[]);

    let delegation_id = Uuid::now_v7();
    let owned = aioverload_iam::Resource::with_attributes(
        "Delegation",
        delegation_id.to_string(),
        aioverload_iam::ResourceAttributes::owned_by([delegator.id, agent.id]),
    );

    // The admin reads any delegation.
    assert_allowed(
        &authorizer
            .authorize(&admin, "iam.delegation.read", &owned, &context)
            .await,
        "an org admin reads the delegation",
    );
    // The delegator and the agent — both owners, no roles — read it.
    assert_allowed(
        &authorizer
            .authorize(&delegator, "iam.delegation.read", &owned, &context)
            .await,
        "the delegator reads its delegation",
    );
    assert_allowed(
        &authorizer
            .authorize(&agent, "iam.delegation.read", &owned, &context)
            .await,
        "the agent reads its delegation",
    );
    // A third principal is denied.
    assert_denied(
        &authorizer
            .authorize(&third, "iam.delegation.read", &owned, &context)
            .await,
        "a bystander is denied",
    );

    // An absent owner attribute can only deny: the same resource without
    // resolved attributes refuses even the delegator (the owner clause
    // cannot be satisfied), while the admin passes through the role arm.
    let unresolved = aioverload_iam::Resource::new("Delegation", delegation_id.to_string());
    assert_denied(
        &authorizer
            .authorize(&delegator, "iam.delegation.read", &unresolved, &context)
            .await,
        "no resolved attributes means no owner can be proven",
    );
    assert_allowed(
        &authorizer
            .authorize(&admin, "iam.delegation.read", &unresolved, &context)
            .await,
        "the role arm needs no attributes",
    );

    // An empty owner set — the resource is known but owns nobody — denies
    // everyone but the role arm.
    let unowned = aioverload_iam::Resource::with_attributes(
        "Delegation",
        delegation_id.to_string(),
        aioverload_iam::ResourceAttributes::empty(),
    );
    assert_denied(
        &authorizer
            .authorize(&delegator, "iam.delegation.read", &unowned, &context)
            .await,
        "an empty owner set denies",
    );
    Ok(())
}
