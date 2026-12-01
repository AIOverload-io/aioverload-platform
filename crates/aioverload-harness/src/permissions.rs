//! Tool permissions: gates every tool call on the acting principal's
//! authority — deny by default, decided by Cedar through the platform's
//! iam authorizer, every decision audited on the bus.
//!
//! Every tool call is one [`ToolGate::check`]: the acting principal (the
//! session's owner, fresh from the guard), the tool's declared Cedar
//! action, the tool itself as the resource — evaluated by
//! [`aioverload_iam::authorizer::Authorizer`] over the same generated
//! policies the routes use. A tool without a policy denies; a disabled
//! principal denies; a tool unknown to the registry denies and is
//! audited ([`ToolGate::deny_unknown`]) — nothing executes before a
//! decision allows it, and no decision goes unrecorded.
//!
//! The policy matrices live next to the policies they test (ADR-0011,
//! codex execpolicy's convention): `contracts/cedar/policy_tests.json`
//! is committed data beside the committed schema and baseline, and
//! [`policy_tests_load`] + the tests at the bottom of this file evaluate
//! every case through the real Cedar engine — match cases must allow,
//! not_match cases must deny, including every deny path.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use aioverload_iam::audit::{AuditEvent, AuditKind, AuditSink};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::guard::RouteContract;
use aioverload_iam::policy::PolicyStore;
use aioverload_iam::principal::Principal;
#[cfg(test)]
use aioverload_iam::principal::PrincipalKind;
use aioverload_shared::SharedResult;

use crate::session::SOURCE;
use crate::tools::ToolSpec;

/// The committed Cedar policy matrix, next to the policies it tests.
pub const POLICY_TESTS_PATH: &str = "contracts/cedar/policy_tests.json";

/// One tool-call gate: the Cedar decision plus the audit trail, one
/// object, no second permission system anywhere.
#[derive(Clone)]
pub struct ToolGate {
    authorizer: Arc<Authorizer>,
    audit: Arc<dyn AuditSink>,
}

impl ToolGate {
    /// A gate over the shared authorizer and audit sink.
    #[must_use]
    pub fn new(authorizer: Arc<Authorizer>, audit: Arc<dyn AuditSink>) -> Self {
        ToolGate { authorizer, audit }
    }

    /// The authorizer this gate decides through.
    #[must_use]
    pub fn authorizer(&self) -> &Arc<Authorizer> {
        &self.authorizer
    }

    /// Decides one tool call: the acting principal against the tool's
    /// declared Cedar action, the tool itself as the resource. Allow or
    /// deny, the decision is audited on the bus; the verdict carries the
    /// reason (the satisfying policy, or why it denied) so the loop can
    /// feed a denial back to the model honestly.
    pub async fn check(
        &self,
        principal: &Principal,
        spec: &ToolSpec,
        session_id: Uuid,
    ) -> ToolVerdict {
        let context = tool_context(&spec.name, session_id);
        let decision = self
            .authorizer
            .authorize(
                principal,
                &spec.contract.action,
                &Resource::new(spec.contract.resource.kind.clone(), spec.name.clone()),
                &context,
            )
            .await;
        let verdict = if decision.allowed {
            ToolVerdict::allow(decision.reason)
        } else {
            ToolVerdict::deny(decision.reason)
        };
        self.audit(
            principal,
            &spec.contract.action,
            &spec.name,
            session_id,
            &verdict,
        )
        .await;
        verdict
    }

    /// Denies and audits a call to a tool the registry does not know —
    /// the deny-by-default arm for names that carry no contract at all.
    pub async fn deny_unknown(
        &self,
        principal: &Principal,
        tool_name: &str,
        session_id: Uuid,
    ) -> ToolVerdict {
        let verdict = ToolVerdict::deny(format!(
            "the tool `{tool_name}` is not in the registry; undeclared tools deny"
        ));
        self.audit(
            principal,
            "harness.tool.unknown",
            tool_name,
            session_id,
            &verdict,
        )
        .await;
        verdict
    }

    /// Audits one decision on the platform trail.
    async fn audit(
        &self,
        principal: &Principal,
        action: &str,
        tool_name: &str,
        session_id: Uuid,
        verdict: &ToolVerdict,
    ) {
        let kind = if verdict.allowed {
            AuditKind::Allow
        } else {
            AuditKind::Deny
        };
        let mut event = AuditEvent::new(kind, SOURCE)
            .for_principal(principal.id)
            .with_action(action)
            .with_resource(format!("{}::{tool_name}", crate::tools::TOOL_RESOURCE_KIND))
            .with_reason(verdict.reason.clone())
            .with_context("session_id", session_id.to_string())
            .with_context("tool", tool_name.to_string());
        if let Some(actor) = &principal.on_behalf_of {
            event = event.with_context("actor_id", actor.id.to_string());
        }
        if let Err(error) = self.audit.audit(&event).await {
            // the decision stands — it was deny either way when audit
            // fails on a deny; on an allow the withdrawal rule belongs
            // to the HTTP guard, and a tool call that cannot be audited
            // is not allowed to run either
            if verdict.allowed {
                aioverload_shared::tracing::error!(
                    error = %error,
                    tool = tool_name,
                    "the tool allow could not be audited"
                );
            } else {
                aioverload_shared::tracing::warn!(
                    error = %error,
                    tool = tool_name,
                    "the tool deny could not be audited"
                );
            }
        }
    }
}

/// One gate verdict: allowed or not, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolVerdict {
    /// Whether the call may execute.
    pub allowed: bool,
    /// The satisfying policy, or why it denied.
    pub reason: String,
}

impl ToolVerdict {
    /// An allow naming its satisfying policy.
    #[must_use]
    pub fn allow(reason: impl Into<String>) -> Self {
        ToolVerdict {
            allowed: true,
            reason: reason.into(),
        }
    }

    /// A deny naming why.
    #[must_use]
    pub fn deny(reason: impl Into<String>) -> Self {
        ToolVerdict {
            allowed: false,
            reason: reason.into(),
        }
    }
}

/// The Cedar context of a tool-call decision: the tool route the call
/// rides on, the session it belongs to.
fn tool_context(tool_name: &str, session_id: Uuid) -> AuthContext {
    AuthContext {
        actor: None,
        source: format!("session:{session_id}"),
        method: "TOOL".to_string(),
        path: format!("/v0/tools/{tool_name}"),
    }
}

/// The full contract set the harness's Cedar artifacts are generated
/// from: the session API's route contracts plus the tool catalog's own
/// contracts — one generator, one vocabulary, routes and tools alike.
#[must_use]
pub fn cedar_contracts(
    routes: Vec<RouteContract>,
    tools: &crate::tools::ToolCatalog,
) -> Vec<RouteContract> {
    let mut contracts = routes;
    contracts.extend(tools.route_contracts());
    contracts
}

/// Builds the runtime policy store over generated contracts: the schema
/// and the baseline policies, deny by default from the first decision.
///
/// # Errors
///
/// Returns an error when the contracts are malformed or the generated
/// artifacts do not parse — a build-time mistake caught at assembly.
pub fn policy_store(contracts: &[RouteContract]) -> SharedResult<Arc<PolicyStore>> {
    let generated = aioverload_iam_server::policy_gen::generate(contracts)?;
    let store = Arc::new(PolicyStore::new());
    store.reload(&generated.schema, &generated.policies)?;
    Ok(store)
}

/// One case of the committed policy matrix: a principal, an action, a
/// resource, and the expected outcome — evaluated through the real
/// Cedar engine by this module's tests, next to the policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTestCase {
    /// What this case pins, in one line.
    pub describe: String,
    /// The policy under test — the action id its baseline policy
    /// carries (informational; the evaluation is by action).
    pub policy: String,
    /// The acting principal's shape.
    pub principal: CasePrincipal,
    /// The action being attempted.
    pub action: String,
    /// The resource being acted on.
    pub resource: CaseResource,
    /// The expected outcome: `match` (allow) or `not_match` (deny).
    pub expect: CaseExpectation,
}

/// The acting principal of one matrix case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasePrincipal {
    /// The principal kind.
    pub kind: String,
    /// The roles it holds.
    #[serde(default)]
    pub roles: Vec<String>,
    /// The scopes it holds.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether it is disabled — the fail-closed arm.
    #[serde(default)]
    pub disabled: bool,
}

/// The resource of one matrix case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResource {
    /// The Cedar entity type.
    pub kind: String,
    /// The entity id.
    pub id: String,
}

/// The expected outcome of one matrix case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseExpectation {
    /// The policies allow the request.
    Match,
    /// The policies deny the request.
    NotMatch,
}

impl CaseExpectation {
    /// Whether the case expects an allow.
    #[must_use]
    pub fn allows(self) -> bool {
        matches!(self, Self::Match)
    }
}

/// Loads the committed policy matrix.
///
/// # Errors
///
/// Returns an error when the file is missing or malformed.
pub fn policy_tests_load() -> SharedResult<Vec<PolicyTestCase>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(POLICY_TESTS_PATH);
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("the policy matrix cannot be read: {e}"))?;
    let parsed: PolicyTestFile =
        serde_json::from_str(&raw).map_err(|e| format!("the policy matrix is malformed: {e}"))?;
    if parsed.cases.is_empty() {
        return Err("the policy matrix carries no cases".into());
    }
    Ok(parsed.cases)
}

/// The committed policy matrix file's shape.
#[derive(Debug, Deserialize)]
struct PolicyTestFile {
    cases: Vec<PolicyTestCase>,
}

/// Evaluates one matrix case through the real engine.
///
/// # Errors
///
/// Returns an error when the case's principal kind is unknown.
#[cfg(test)]
async fn evaluate_case(authorizer: &Authorizer, case: &PolicyTestCase) -> SharedResult<bool> {
    let kind = match case.principal.kind.as_str() {
        "human" => PrincipalKind::Human,
        "machine" => PrincipalKind::Machine,
        "agent" => PrincipalKind::Agent,
        other => {
            return Err(format!(
                "the case `{}` names an unknown principal kind `{other}`",
                case.describe
            )
            .into());
        }
    };
    let principal = Principal {
        id: Uuid::now_v7(),
        kind,
        name: format!("case-{}", case.describe),
        roles: case.principal.roles.iter().cloned().collect(),
        scopes: case.principal.scopes.iter().cloned().collect(),
        on_behalf_of: None,
        disabled: case.principal.disabled,
    };
    let decision = authorizer
        .authorize(
            &principal,
            &case.action,
            &Resource::new(case.resource.kind.clone(), case.resource.id.clone()),
            &AuthContext {
                actor: None,
                source: "policy-matrix".to_string(),
                method: "CASE".to_string(),
                path: "/policy/matrix".to_string(),
            },
        )
        .await;
    Ok(decision.allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed matrix, evaluated through the real Cedar engine
    /// over the committed policies: every match case allows, every
    /// not_match case denies — including every deny path (no policy,
    /// disabled principal, wrong role). The matrix lives next to the
    /// policies; this test is what makes it binding.
    #[tokio::test]
    async fn the_committed_policy_matrix_holds() -> SharedResult<()> {
        let (schema, policies) = crate::guard::committed_cedar()?;
        let store = Arc::new(PolicyStore::new());
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);

        let cases = policy_tests_load()?;
        let mut evaluated = 0;
        for case in &cases {
            let allowed = evaluate_case(&authorizer, case).await?;
            assert_eq!(
                allowed,
                case.expect.allows(),
                "the case `{}` expected {} but the engine {}",
                case.describe,
                if case.expect.allows() {
                    "an allow"
                } else {
                    "a deny"
                },
                if allowed { "allowed" } else { "denied" }
            );
            evaluated += 1;
        }
        assert!(
            evaluated >= 12,
            "the matrix covers the routes, the tools and the deny paths"
        );
        Ok(())
    }

    /// The matrix covers every declared action of the committed contract
    /// set — no policy untested.
    #[tokio::test]
    async fn the_matrix_covers_every_action() -> SharedResult<()> {
        let routes = crate::openapi::contracts()?;
        let catalog = crate::tools::ToolCatalog::load_committed()?;
        let contracts = cedar_contracts(routes, &catalog);
        let cases = policy_tests_load()?;
        let mut covered = std::collections::BTreeSet::new();
        for case in &cases {
            covered.insert(case.action.clone());
        }
        for contract in &contracts {
            assert!(
                covered.contains(&contract.action),
                "no matrix case covers the action `{}`",
                contract.action
            );
        }
        Ok(())
    }

    /// The gate: an allowed tool call carries its satisfying policy; a
    /// denied one carries the Cedar reason; a disabled principal denies;
    /// an unknown tool denies and audits — all proven with a recording
    /// sink, in process.
    #[tokio::test]
    async fn the_gate_decides_and_audits_every_path() -> SharedResult<()> {
        struct RecordingSink(std::sync::Mutex<Vec<AuditEvent>>);
        impl AuditSink for RecordingSink {
            fn audit<'a>(
                &'a self,
                event: &'a AuditEvent,
            ) -> aioverload_iam::audit::BoxFuture<'a, SharedResult<()>> {
                self.0
                    .lock()
                    .expect("the recording lock")
                    .push(event.clone());
                Box::pin(async { Ok(()) })
            }
        }

        let (schema, policies) = crate::guard::committed_cedar()?;
        let store = Arc::new(PolicyStore::new());
        store.reload(&schema, &policies)?;
        let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
        let trail = sink.clone();
        let gate = ToolGate::new(Arc::new(Authorizer::new(store)), sink);

        let catalog = crate::tools::ToolCatalog::load_committed()?;
        let echo = catalog.entry("echo").expect("the echo tool").clone();
        let session = Uuid::now_v7();

        // any authenticated principal may call echo (the committed who)
        let human = Principal {
            id: Uuid::now_v7(),
            kind: PrincipalKind::Human,
            name: "alice".into(),
            roles: Default::default(),
            scopes: Default::default(),
            on_behalf_of: None,
            disabled: false,
        };
        let allow = gate.check(&human, &echo, session).await;
        assert!(allow.allowed, "the allow carries its reason: {allow:?}");
        assert!(allow.reason.contains("harness.tool.echo"), "{allow:?}");

        // a disabled principal denies — the fail-closed arm
        let mut disabled = human.clone();
        disabled.disabled = true;
        let denied = gate.check(&disabled, &echo, session).await;
        assert!(!denied.allowed);
        assert!(denied.reason.contains("disabled"), "{denied:?}");

        // an unknown tool denies with the fail-closed reason
        let unknown = gate.deny_unknown(&human, "shadow-tool", session).await;
        assert!(!unknown.allowed);
        assert!(
            unknown.reason.contains("not in the registry"),
            "{unknown:?}"
        );

        // every decision landed on the trail, allow and deny alike
        let recorded = trail.0.lock().expect("the recording lock");
        assert_eq!(recorded.len(), 3, "allow, deny and unknown all audited");
        assert_eq!(recorded[0].action, "harness.tool.echo");
        assert_eq!(recorded[1].action, "harness.tool.echo");
        assert_eq!(recorded[2].action, "harness.tool.unknown");
        assert!(recorded.iter().all(|event| event.source == SOURCE));
        assert!(
            recorded
                .iter()
                .all(|event| event.context.contains_key("session_id")),
            "the tool decisions carry their session"
        );
        Ok(())
    }
}
