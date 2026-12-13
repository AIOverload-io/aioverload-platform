//! The production guard adapters of the connector's action face — thin,
//! generic plumbing over the iam and events ports (the same shapes the
//! orchestrator's own command face uses): proof verification against iam's
//! public key, delegation introspection over iam's HTTP API, Cedar
//! authorization over the committed baseline, audit on iam's single trail,
//! and proof minting with the connector's own credential. The connector
//! never imports the orchestrator; these adapters are its own.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::command::{
    BoxFuture, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandDecision, CommandDelegation, DelegationActor, ProofMinter,
    ProofVerifier, PublisherClaims, PublisherKind,
};
use aioverload_events::subject::Subject;
use aioverload_iam::audit::{AuditEvent, AuditKind};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Principal, PrincipalKind};
use aioverload_iam::token::TokenVerifier;
use aioverload_shared::SharedResult;
use serde_json::json;
use uuid::Uuid;

/// Maps iam's principal kind onto the events vocabulary.
fn publisher_kind(kind: PrincipalKind) -> PublisherKind {
    match kind {
        PrincipalKind::Human => PublisherKind::Human,
        PrincipalKind::Machine => PublisherKind::Machine,
        PrincipalKind::Agent => PublisherKind::Agent,
    }
}

/// The production proof verifier: iam's public-key PASETO verifier, its
/// claims mapped onto the guard's.
pub struct IamProofVerifier {
    /// The iam verifier (public key only).
    verifier: TokenVerifier,
}

impl IamProofVerifier {
    /// Wraps iam's verifier.
    #[must_use]
    pub fn new(verifier: TokenVerifier) -> Self {
        IamProofVerifier { verifier }
    }
}

impl ProofVerifier for IamProofVerifier {
    fn verify<'a>(&'a self, proof: &'a str) -> BoxFuture<'a, SharedResult<PublisherClaims>> {
        Box::pin(async move {
            let claims = self.verifier.verify(proof)?;
            Ok(PublisherClaims {
                subject: claims.subject,
                kind: publisher_kind(claims.kind),
                scopes: claims.scopes,
                on_behalf_of: claims.on_behalf_of.map(|actor| DelegationActor {
                    id: actor.id,
                    kind: publisher_kind(actor.kind),
                    delegation_id: actor.delegation_id,
                }),
                audience: claims.audience,
                payload_hash: claims.payload_hash,
                token_id: claims.token_id,
                expires_at: claims.expires_at,
            })
        })
    }
}

/// One delegation's fresh record, as iam's introspection returns it.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DelegationDetail {
    /// The delegation id.
    pub delegation_id: Uuid,
    /// The agent the delegation was minted for.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The granted scopes.
    pub scopes: Vec<String>,
    /// When the delegation expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
}

/// The production delegation source: iam's introspection over HTTP, read
/// fresh per command so the read is authorized and audited like any other.
pub struct IamDelegationSource {
    /// The HTTP client, with short timeouts so a hung iam fails fast.
    http: reqwest::Client,
    /// The iam API base URL.
    base: reqwest::Url,
}

impl IamDelegationSource {
    /// Builds the source for an iam API at `iam_url`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the client cannot be
    /// built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamDelegationSource { http, base })
    }

    /// Loads one delegation's fresh record with the caller's own token.
    ///
    /// # Errors
    ///
    /// Returns an error when iam cannot answer or refuses the read.
    pub async fn load(&self, id: Uuid, bearer: &str) -> SharedResult<Option<DelegationDetail>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(["v0", "delegations", &id.to_string()]);
        let response = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let detail: DelegationDetail = response
                    .json()
                    .await
                    .map_err(|e| format!("the iam API returned a malformed delegation: {e}"))?;
                if detail.delegation_id != id {
                    return Err(format!(
                        "the iam API answered for delegation `{}`, not `{id}`",
                        detail.delegation_id
                    )
                    .into());
                }
                Ok(Some(detail))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            status => Err(format!("the iam API refused the delegation read: {status}").into()),
        }
    }
}

/// The command guard's delegation source over [`IamDelegationSource`].
pub struct IamCommandDelegations {
    /// The introspection client.
    source: IamDelegationSource,
}

impl IamCommandDelegations {
    /// Wraps the introspection source.
    #[must_use]
    pub fn new(source: IamDelegationSource) -> Self {
        IamCommandDelegations { source }
    }
}

impl aioverload_events::command::DelegationSource for IamCommandDelegations {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        proof: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<CommandDelegation>>> {
        Box::pin(async move {
            let detail = self.source.load(delegation_id, proof).await?;
            Ok(detail.map(|detail| CommandDelegation {
                id: detail.delegation_id,
                agent_id: detail.agent_id,
                delegator_id: detail.delegator_id,
                scopes: detail.scopes,
                expires_at: detail.expires_at,
                revoked: detail.revoked,
            }))
        })
    }
}

/// The production authorizer: the platform authorizer over the committed
/// Cedar baseline.
pub struct CedarCommandAuthorizer {
    /// The shared Cedar authorizer.
    authorizer: Arc<Authorizer>,
}

impl CedarCommandAuthorizer {
    /// Wraps the shared authorizer.
    #[must_use]
    pub fn new(authorizer: Arc<Authorizer>) -> Self {
        CedarCommandAuthorizer { authorizer }
    }
}

impl CommandAuthorizer for CedarCommandAuthorizer {
    fn authorize<'a>(
        &'a self,
        decision: &'a CommandDecision<'a>,
    ) -> BoxFuture<'a, SharedResult<CommandAuthorization>> {
        Box::pin(async move {
            let principal = decision.principal;
            let mut cedar_principal = Principal::new(
                principal.id,
                match principal.kind {
                    PublisherKind::Human => PrincipalKind::Human,
                    PublisherKind::Machine => PrincipalKind::Machine,
                    PublisherKind::Agent => PrincipalKind::Agent,
                },
                principal.id.to_string(),
            );
            cedar_principal.roles = principal.roles.iter().cloned().collect();
            cedar_principal.scopes = principal.scopes.iter().cloned().collect();
            let resource = match decision.attributes {
                Some(attributes) => Resource::with_attributes(
                    decision.resource_kind,
                    decision.resource_id,
                    aioverload_iam::resource::ResourceAttributes {
                        owner: attributes.owner.clone(),
                        members: attributes.members.clone(),
                    },
                ),
                None => Resource::new(decision.resource_kind, decision.resource_id),
            };
            let decision_out = self
                .authorizer
                .authorize(
                    &cedar_principal,
                    decision.action,
                    &resource,
                    &AuthContext::default(),
                )
                .await;
            Ok(CommandAuthorization {
                allowed: decision_out.allowed,
                reason: decision_out.reason,
            })
        })
    }
}

/// The production audit sink: command decisions become iam audit events on
/// the platform's single trail — an allow that cannot be audited is
/// withdrawn by the guard.
pub struct CommandAuditBridge {
    /// The audit sink (the connector's transactional outbox sink).
    sink: std::sync::Arc<dyn aioverload_iam::audit::AuditSink>,
    /// The guarding service name.
    service: String,
}

impl CommandAuditBridge {
    /// Wraps the audit sink.
    #[must_use]
    pub fn new(
        sink: std::sync::Arc<dyn aioverload_iam::audit::AuditSink>,
        service: impl Into<String>,
    ) -> Self {
        CommandAuditBridge {
            sink,
            service: service.into(),
        }
    }
}

impl CommandAuditSink for CommandAuditBridge {
    fn audit<'a>(&'a self, event: &'a CommandAuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let kind = match event.kind {
                CommandAuditKind::Allow => AuditKind::Allow,
                CommandAuditKind::Deny => AuditKind::Deny,
            };
            let mut audit = AuditEvent::new(kind, &self.service)
                .with_action(&event.action)
                .with_resource(&event.resource)
                .with_reason(&event.reason)
                .with_context("subject", event.subject.clone())
                .with_context("face", "nats");
            if let Some(principal_id) = event.principal_id {
                audit = audit.for_principal(principal_id);
            }
            if let Some(command_id) = event.command_id {
                audit = audit.with_context("command_id", command_id.to_string());
            }
            if let Some(actor_id) = event.actor_id {
                audit = audit.with_context("actor_id", actor_id.to_string());
            }
            if let Some(delegation_id) = event.delegation_id {
                audit = audit.with_context("delegation_id", delegation_id.to_string());
            }
            self.sink.audit(&audit).await
        })
    }
}

/// The production proof minter: proofs from iam's real
/// `POST /v0/command-proofs`, minted with the connector's own credential.
pub struct IamProofMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: reqwest::Url,
    /// The connector's credential.
    token: String,
}

impl IamProofMinter {
    /// Builds the minter for an iam API at `iam_base`, presenting `token`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid.
    pub fn new(iam_base: &str, token: impl Into<String>) -> SharedResult<Self> {
        let mut iam_base = reqwest::Url::parse(iam_base)
            .map_err(|e| format!("the iam URL `{iam_base}` is invalid: {e}"))?;
        iam_base
            .path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .pop_if_empty();
        Ok(IamProofMinter {
            http: reqwest::Client::new(),
            iam_base,
            token: token.into(),
        })
    }
}

impl std::fmt::Debug for IamProofMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the credential never prints
        f.debug_struct("IamProofMinter")
            .field("iam_base", &self.iam_base.as_str())
            .field("token", &"(redacted)")
            .finish()
    }
}

impl ProofMinter for IamProofMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
                .post(format!("{}v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({ "subject": subject.to_string(), "payload_hash": payload_hash }))
                .send()
                .await
                .map_err(|e| format!("the proof mint could not reach iam: {e}"))?;
            if !response.status().is_success() {
                return Err(
                    format!("iam refused the proof mint: {}", response.text().await?).into(),
                );
            }
            let body: serde_json::Value = response.json().await?;
            Ok(body["proof"]
                .as_str()
                .ok_or_else(|| "iam's response carried no proof".to_string())?
                .to_string())
        })
    }
}
