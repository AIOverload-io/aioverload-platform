//! The bridge NATS command face (ADR-0013, ADR-0016, ADR-0019 §3): guarded,
//! fail-closed deployment commands on resource-scoped subjects — the
//! platform-facing twin of the agent wire protocol.
//!
//! # The commands
//!
//! | Subject                                          | Verb      | Action                      | Who                |
//! |--------------------------------------------------|-----------|-----------------------------|--------------------|
//! | `bridge.v0.deployment.<id>.cmd.message`          | `message` | `bridge.deployments.message` | owner or org-admin |
//! | `bridge.v0.deployment.<id>.cmd.stop`             | `stop`    | `bridge.deployments.stop`    | owner or org-admin |
//!
//! The resource kind is `BridgeDeployment`. Proofs never carry roles, so the
//! org-admin arm — declared for vocabulary parity — stays inert on this
//! face; what remains is the owner arm, resolved **fresh at every decision
//! from the immutable `owner_id` injected into the bridge config at
//! composition** ([`ConfigOwners`]) — never from the payload. One bridge,
//! one deployment, one owner: a fresh read of the in-memory config per
//! decision is the slice's ownership source of truth (ADR-0019 §3). The
//! contracts are committed as data (`contracts/commands.json`, regenerated
//! with `UPDATE_CONTRACTS=1 cargo test`), payload schemas included, and the
//! Cedar baseline generated from the same contracts is committed under
//! `contracts/cedar/`.
//!
//! # The composition — nothing is duplicated
//!
//! - **Identity, authorization, audit** ride the events crate's
//!   [`CommandGuard`] with production ports to the real iam: proofs verify
//!   against iam's public key ([`IamProofVerifier`]), delegation chains
//!   introspect over iam's API ([`IamCommandDelegations`]), the Cedar
//!   decision runs on the committed baseline ([`CedarCommandAuthorizer`]),
//!   and decisions land on the platform's single audit trail
//!   ([`CommandAuditBridge`]).
//! - **Idempotence is a best-effort in-memory dedup** ([`MemoryIdempotency`]):
//!   the bridge holds no run/session store and no durable journal — a
//!   durable bridge journal would be the concurrent store ADR-0015 §3
//!   forbids. A duplicate command id replays the recorded reply without
//!   re-reaching the agent; a bridge restart empties the map, so a restart
//!   mid-turn may re-deliver to the agent — the accepted, documented slice
//!   limit (ADR-0019 §3). Authoritative idempotence stays in the owning
//!   services: D2 relays reuse the caller's command id as the harness
//!   envelope id, so a duplicate replays from the harness session journal
//!   with no second turn.
//! - **Replies, outputs and status** ride the deployment's own subjects:
//!   `bridge.v0.deployment.<id>.evt.reply` (the correlated reply of every
//!   processed command, `correlation_id` = the command id),
//!   `...evt.output` (the agent's output, `correlation_id` and
//!   `causation_id` chained to the causing command) and `...evt.status`
//!   (bridge and agent lifecycle). A disconnected caller resumes by
//!   re-attaching a durable consumer on the `BRIDGE_EVT` stream from its
//!   last ack.
//!
//! # Serving
//!
//! The daemon serves the **JetStream durable pull consumer** on the
//! `BRIDGE_CMD` WorkQueue stream (async-first, ADR-0013): one durable per
//! deployment, filtered to the deployment's own command subtree, so every
//! command is processed by exactly one bridge. Only a guard-source
//! unavailability naks for redelivery; a handler (relay) error is a final
//! reply and is acked — the honest answer reached the caller, and nothing
//! is silently re-executed. Commands published while the bridge is down
//! wait in the stream; the caller's bounded reply wait fails honestly, and
//! the bridge processes the backlog when it returns.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use aioverload_events::command::{
    self, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandRegistry, CommandWho,
    DelegationActor, DelegationSource, IdempotencyStore, OwnerAttributes, OwnerResolver,
    ProofVerifier, PublisherClaims, PublisherKind,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_iam::audit::{AuditEvent, AuditKind, AuditPublisher};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Principal, PrincipalKind};
use aioverload_shared::tracing;

use crate::relay::Relay;

/// The subject domain of the bridge command face.
pub const DOMAIN: &str = "bridge";
/// The subject kind of the bridge command face.
pub const KIND: &str = "deployment";
/// The Cedar entity type of the bridge command face's resource.
pub const RESOURCE_KIND: &str = "BridgeDeployment";
/// The umbrella filter every bridge command arrives on.
pub const COMMAND_FILTER: &str = "bridge.v0.deployment.*.cmd.>";
/// The umbrella filter every bridge event rides.
pub const EVT_FILTER: &str = "bridge.v0.deployment.*.evt.>";
/// The stream's duplicate window: above the publisher's retry horizon, per
/// ADR-0016 (the in-memory dedup stays a bounded shortcut).
pub const DUPLICATE_WINDOW: Duration = Duration::from_secs(900);
/// The service name traces, events and audit rows are attributed to.
pub const SERVICE: &str = "bridge-service";

/// Where the committed contract document lives, relative to the crate root.
pub const CONTRACTS_PATH: &str = "contracts/commands.json";

/// The committed Cedar schema, generated from this face's contracts by
/// iam's policy generator (`UPDATE_CONTRACTS=1 cargo test` regenerates; the
/// drift test fails when either side changes).
const CEDAR_SCHEMA: &str = include_str!("../contracts/cedar/schema.json");

/// The committed Cedar baseline policies, same generator, same drift test.
/// The format is iam's `render_baseline`: `// id`-commented, `@id`-annotated
/// policy blocks.
const CEDAR_BASELINE: &str = include_str!("../contracts/cedar/baseline.cedar");

/// The `message` command payload: one user message. The command id is the
/// envelope id; the deployment id is the subject's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageCommand {
    /// The message text.
    pub content: String,
}

/// The `stop` command payload: empty — the subject names everything, the
/// envelope id is the command id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopCommand {}

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    let owner_or_admin = || CommandWho {
        roles: vec!["org-admin".to_string()],
        owner: true,
        ..CommandWho::default()
    };
    vec![
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "message".to_string(),
            action: "bridge.deployments.message".to_string(),
            resource_kind: RESOURCE_KIND.to_string(),
            who: owner_or_admin(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "stop".to_string(),
            action: "bridge.deployments.stop".to_string(),
            resource_kind: RESOURCE_KIND.to_string(),
            who: owner_or_admin(),
        },
    ]
}

/// The registry over [`contracts`].
///
/// # Errors
///
/// Returns an error when a contract is malformed — a boot-time bug.
pub fn registry() -> SharedResult<CommandRegistry> {
    CommandRegistry::new(contracts())
}

/// The umbrella subject filter, parsed.
///
/// # Errors
///
/// Returns an error when the constant does not parse — a boot-time bug.
pub fn command_filter() -> SharedResult<SubjectFilter> {
    SubjectFilter::new(COMMAND_FILTER)
}

/// The per-deployment command filter the durable consumer pulls:
/// `bridge.v0.deployment.<id>.cmd.>`.
///
/// # Errors
///
/// Returns an error when the deployment id does not form a valid subject
/// segment.
pub fn deployment_filter(deployment_id: Uuid) -> SharedResult<SubjectFilter> {
    SubjectFilter::new(format!("bridge.v0.deployment.{deployment_id}.cmd.>"))
}

/// The correlated reply subject of one deployment's commands:
/// `bridge.v0.deployment.<id>.evt.reply`.
///
/// # Errors
///
/// Returns an error when the deployment id does not form a valid subject
/// segment.
pub fn reply_subject(deployment_id: Uuid) -> SharedResult<Subject> {
    Subject::new(
        DOMAIN,
        Version::V0,
        format!("deployment.{deployment_id}.evt.reply"),
    )
}

/// The output subject of one deployment:
/// `bridge.v0.deployment.<id>.evt.output`.
///
/// # Errors
///
/// Returns an error when the deployment id does not form a valid subject
/// segment.
pub fn output_subject(deployment_id: Uuid) -> SharedResult<Subject> {
    Subject::new(
        DOMAIN,
        Version::V0,
        format!("deployment.{deployment_id}.evt.output"),
    )
}

/// The status subject of one deployment:
/// `bridge.v0.deployment.<id>.evt.status`.
///
/// # Errors
///
/// Returns an error when the deployment id does not form a valid subject
/// segment.
pub fn status_subject(deployment_id: Uuid) -> SharedResult<Subject> {
    Subject::new(
        DOMAIN,
        Version::V0,
        format!("deployment.{deployment_id}.evt.status"),
    )
}

/// The Cedar route contracts of this face, in iam's own vocabulary: one per
/// command, method `NATS`, the subject filter as the path — the exact shape
/// iam's policy generator turns into the committed schema and baseline.
#[must_use]
pub fn cedar_route_contracts() -> Vec<aioverload_iam::guard::RouteContract> {
    contracts()
        .iter()
        .map(|contract| aioverload_iam::guard::RouteContract {
            method: "NATS".to_string(),
            path: contract
                .filter()
                .map(|filter| filter.to_string())
                .unwrap_or_default(),
            operation_id: contract.action.clone(),
            action: contract.action.clone(),
            resource: aioverload_iam::guard::ResourceSpec {
                kind: contract.resource_kind.clone(),
                selector: aioverload_iam::guard::ResourceSelector::Literal {
                    id: "subject".to_string(),
                },
            },
            access: aioverload_iam::guard::Access::SignedIn,
            who: aioverload_iam::guard::Who {
                roles: contract.who.roles.clone(),
                self_resource: false,
                owner: contract.who.owner,
                members: contract.who.members,
            },
        })
        .collect()
}

/// The committed Cedar authorization data: the schema and the baseline
/// policies generated from this face's own contracts.
///
/// # Errors
///
/// Returns an error when the committed artifacts are malformed or carry no
/// policies — a build-time mistake, caught here instead of at the first
/// decision.
pub fn committed_cedar()
-> SharedResult<(serde_json::Value, Vec<aioverload_iam::policy::PolicyText>)> {
    let schema: serde_json::Value = serde_json::from_str(CEDAR_SCHEMA)
        .map_err(|e| format!("the committed Cedar schema is malformed: {e}"))?;
    let policies = parse_baseline(CEDAR_BASELINE)?;
    Ok((schema, policies))
}

/// Parses the committed baseline format — iam's `render_baseline` output:
/// one block per policy, `// <id>` comment, `@id("<id>")` annotation, the
/// Cedar source, a blank line between blocks. The same parser the sandbox
/// guard carries (the committed format is iam's).
///
/// # Errors
///
/// Returns an error when a block is malformed or the annotation and the
/// comment disagree.
fn parse_baseline(text: &str) -> SharedResult<Vec<aioverload_iam::policy::PolicyText>> {
    let mut policies = Vec::new();
    let mut id: Option<String> = None;
    let mut cedar = String::new();
    for line in text.lines() {
        if let Some(commented) = line.strip_prefix("// ") {
            if let Some(finished) = id.take() {
                policies.push(aioverload_iam::policy::PolicyText {
                    id: finished,
                    cedar: cedar.trim_end().to_string(),
                });
                cedar.clear();
            }
            id = Some(commented.trim().to_string());
            continue;
        }
        if let Some(rest) = line.trim().strip_prefix("@id(\"") {
            let annotated = rest
                .strip_suffix("\")")
                .ok_or_else(|| "a policy @id annotation is not closed".to_string())?;
            let expected = id
                .as_ref()
                .ok_or_else(|| "a policy block has no id comment".to_string())?;
            if expected != annotated {
                return Err(
                    format!("the policy block `{expected}` is annotated `{annotated}`").into(),
                );
            }
            continue;
        }
        if id.is_some() {
            cedar.push_str(line);
            cedar.push('\n');
        }
    }
    if let Some(finished) = id.take() {
        policies.push(aioverload_iam::policy::PolicyText {
            id: finished,
            cedar: cedar.trim_end().to_string(),
        });
    }
    if policies.is_empty() {
        return Err("the committed Cedar baseline carries no policies".into());
    }
    Ok(policies)
}

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema, plus the stream
/// and reply-channel declarations — the messaging face's `openapi.json`,
/// committed at `contracts/commands.json`.
#[must_use]
pub fn contract_document() -> serde_json::Value {
    let schemas: [(&str, schemars::Schema); 2] = [
        ("message", schemars::schema_for!(MessageCommand)),
        ("stop", schemars::schema_for!(StopCommand)),
    ];
    let commands: Vec<serde_json::Value> = contracts()
        .iter()
        .map(|contract| {
            let schema = schemas
                .iter()
                .find(|(verb, _)| *verb == contract.verb)
                .map(|(_, schema)| schema.clone())
                .unwrap_or_default();
            serde_json::json!({
                "subject_filter": contract.filter().map(|f| f.to_string()).unwrap_or_default(),
                "verb": contract.verb,
                "action": contract.action,
                "resource_kind": contract.resource_kind,
                "who": contract.who,
                "payload_schema": schema,
            })
        })
        .collect();
    serde_json::json!({
        "service": "bridge",
        "domain": DOMAIN,
        "version": "v0",
        "kind": KIND,
        "stream": {
            "name": crate::config::DEFAULT_STREAM,
            "retention": "workqueue",
            "subjects": [COMMAND_FILTER],
            "duplicate_window_seconds": DUPLICATE_WINDOW.as_secs(),
        },
        "event_stream": {
            "name": crate::config::DEFAULT_EVT_STREAM,
            "retention": "limits",
            "subjects": [EVT_FILTER],
        },
        "reply_channel": {
            "subject_pattern": "bridge.v0.deployment.<deployment_id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id and whose payload is the recorded command reply. Deliberately neither an _INBOX (the JetStream publish acknowledgement would race it on stream-captured subjects) nor a status subject (those carry bridge lifecycle): a caller subscribes here before publishing and matches its own command id. Best-effort: the in-memory dedup is a bounded shortcut, and redelivering the same envelope republishes the recorded reply while the bridge process lives.",
        },
        "output_channel": {
            "subject_pattern": "bridge.v0.deployment.<deployment_id>.evt.output",
            "description": "The agent's output, one event per chunk (D1: wire output frames as they arrive; D2: the harness session events of the turn), each envelope carrying correlation_id and causation_id of the command that caused it.",
        },
        "status_channel": {
            "subject_pattern": "bridge.v0.deployment.<deployment_id>.evt.status",
            "description": "The bridge and agent lifecycle: ready, agent_connected, agent_disconnected, stopping.",
        },
        "commands": commands,
    })
}

/// The publisher of the deployment's reply, output and status channels.
/// Best-effort by design: a lost reply event is recovered by redelivering
/// the same envelope while the bridge process lives. Proofs and tokens are
/// never part of an emitted event.
#[derive(Clone)]
pub struct BridgeEvents {
    /// The bus the events ride.
    bus: EventBus,
    /// The deployment every subject belongs to.
    deployment_id: Uuid,
    /// The emitting service, as the envelope source.
    source: String,
}

impl BridgeEvents {
    /// Wraps the bus for one deployment.
    #[must_use]
    pub fn new(bus: EventBus, deployment_id: Uuid, source: impl Into<String>) -> Self {
        BridgeEvents {
            bus,
            deployment_id,
            source: source.into(),
        }
    }

    /// Publishes the recorded reply of one command on the reply channel,
    /// correlated by the command id. `outcome` is the handler's result:
    /// `Ok(value)` or `Err(reason)`, shaped as the platform's tagged
    /// command outcome. Failures are logged and dropped — a redelivery of
    /// the envelope replays the reply.
    pub async fn reply(&self, command_id: Uuid, outcome: &Result<serde_json::Value, String>) {
        let payload = match outcome {
            Ok(value) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Ok": value },
            }),
            Err(reason) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Err": reason },
            }),
        };
        self.publish_recorded_reply(&payload).await;
    }

    /// Republishes an already-recorded reply value (the guard-level replay
    /// path: the dedup hands back the exact bytes the first delivery
    /// recorded).
    pub async fn publish_recorded_reply(&self, reply: &serde_json::Value) {
        let Ok(subject) = reply_subject(self.deployment_id) else {
            return;
        };
        let mut envelope = EventEnvelope::new(self.source.clone(), reply.clone());
        if let Some(command_id) = reply
            .get("command_id")
            .and_then(|id| id.as_str())
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            envelope = envelope.with_correlation_id(command_id);
        }
        if let Err(error) = self.bus.publish(&subject, &envelope).await {
            tracing::warn!(
                error = %error,
                %subject,
                "a command reply event could not be published; a redelivery of the envelope replays it"
            );
        }
    }

    /// Publishes one output event, causally chained to the command that
    /// caused it (`correlation_id` and `causation_id` are the command id).
    pub async fn output(&self, command_id: Uuid, payload: serde_json::Value) {
        let Ok(subject) = output_subject(self.deployment_id) else {
            return;
        };
        let envelope = EventEnvelope::new(self.source.clone(), payload)
            .with_correlation_id(command_id)
            .with_causation_id(command_id);
        if let Err(error) = self.bus.publish(&subject, &envelope).await {
            tracing::warn!(
                error = %error,
                %subject,
                "an output event could not be published"
            );
        }
    }

    /// Publishes one status event (`ready`, `agent_connected`,
    /// `agent_disconnected`, `stopping`, ...).
    pub async fn status(&self, status: &str, detail: serde_json::Value) {
        let Ok(subject) = status_subject(self.deployment_id) else {
            return;
        };
        let payload = serde_json::json!({
            "status": status,
            "deployment_id": self.deployment_id,
            "detail": detail,
        });
        let envelope = EventEnvelope::new(self.source.clone(), payload);
        if let Err(error) = self.bus.publish(&subject, &envelope).await {
            tracing::warn!(
                error = %error,
                %subject,
                "a status event could not be published"
            );
        }
    }
}

/// The production proof verifier: iam's public-key PASETO verifier, its
/// claims mapped onto the guard's. Signature and expiry failures are the
/// verifier's; every error is a denial at the guard.
pub struct IamProofVerifier {
    /// The iam verifier (public key only).
    verifier: aioverload_iam::token::TokenVerifier,
}

impl IamProofVerifier {
    /// Wraps iam's verifier.
    #[must_use]
    pub fn new(verifier: aioverload_iam::token::TokenVerifier) -> Self {
        IamProofVerifier { verifier }
    }
}

/// Maps iam's principal kind onto the events vocabulary.
fn publisher_kind(kind: PrincipalKind) -> PublisherKind {
    match kind {
        PrincipalKind::Human => PublisherKind::Human,
        PrincipalKind::Machine => PublisherKind::Machine,
        PrincipalKind::Agent => PublisherKind::Agent,
    }
}

impl ProofVerifier for IamProofVerifier {
    fn verify<'a>(
        &'a self,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<PublisherClaims>> {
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

/// A delegation as iam's introspection route answers it.
#[derive(Debug, Clone, Deserialize)]
struct DelegationIntrospection {
    /// The delegation id.
    delegation_id: Uuid,
    /// The delegator the agent acts on behalf of.
    delegator_id: Uuid,
    /// The agent holding the delegation.
    agent_id: Uuid,
    /// The delegated scopes.
    scopes: Vec<String>,
    /// When the delegation expires.
    expires_at: chrono::DateTime<chrono::Utc>,
    /// Whether the delegation was revoked.
    revoked: bool,
}

/// The production delegation source: iam's introspection over HTTP,
/// presenting the publisher's proof as the read credential — the documented
/// fallback of the port for a service with no credential of its own (a D1
/// bridge holds none; the parties-only gate refusing a broken chain
/// surfaces as a fail-closed source error).
pub struct IamCommandDelegations {
    /// The HTTP client, built with short timeouts: a hung iam fails fast.
    http: reqwest::Client,
    /// The iam API base URL.
    base: reqwest::Url,
}

impl IamCommandDelegations {
    /// Builds the source for an iam API at `iam_url`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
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
        Ok(IamCommandDelegations { http, base })
    }
}

impl DelegationSource for IamCommandDelegations {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<command::CommandDelegation>>> {
        Box::pin(async move {
            let url = self
                .base
                .join(&format!("v0/delegations/{delegation_id}"))
                .map_err(|e| format!("the iam introspection URL does not build: {e}"))?;
            let response = self
                .http
                .get(url)
                .bearer_auth(proof)
                .send()
                .await
                .map_err(|e| format!("the delegation introspection could not reach iam: {e}"))?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let status = response.status();
            if !status.is_success() {
                return Err(format!("the delegation introspection was refused ({status})").into());
            }
            let detail = response
                .json::<DelegationIntrospection>()
                .await
                .map_err(|e| format!("the delegation introspection does not parse: {e}"))?;
            if detail.delegation_id != delegation_id {
                return Err(format!(
                    "the iam API answered for delegation `{}`, not `{delegation_id}`",
                    detail.delegation_id
                )
                .into());
            }
            Ok(Some(command::CommandDelegation {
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
/// Cedar baseline — generated from the very contracts the registry
/// resolves, so the face and its policies can never drift apart.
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
    ) -> command::BoxFuture<'a, SharedResult<CommandAuthorization>> {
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
/// withdrawn by the guard, exactly like an HTTP allow.
pub struct CommandAuditBridge {
    /// The iam audit publisher (the same bus the platform audits on).
    publisher: AuditPublisher,
    /// The guarding service name.
    service: String,
}

impl CommandAuditBridge {
    /// Wraps the audit publisher.
    #[must_use]
    pub fn new(publisher: AuditPublisher, service: impl Into<String>) -> Self {
        CommandAuditBridge {
            publisher,
            service: service.into(),
        }
    }
}

impl CommandAuditSink for CommandAuditBridge {
    fn audit<'a>(
        &'a self,
        event: &'a CommandAuditEvent,
    ) -> command::BoxFuture<'a, SharedResult<()>> {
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
            self.publisher.publish(&audit).await
        })
    }
}

/// The owner resolver of the slice (ADR-0019 §3): the immutable `owner_id`
/// injected into the bridge config at composition. The config lives in
/// process memory and never changes, so reading it per decision IS the
/// fresh read — one bridge, one deployment, one owner. Any other resource
/// is unknown, and unknown denies uniformly.
pub struct ConfigOwners {
    /// The deployment this bridge serves.
    deployment_id: Uuid,
    /// The immutable owner, injected at composition.
    owner_id: Uuid,
}

impl ConfigOwners {
    /// Wraps the composition's coordinates.
    #[must_use]
    pub fn new(deployment_id: Uuid, owner_id: Uuid) -> Self {
        ConfigOwners {
            deployment_id,
            owner_id,
        }
    }
}

impl OwnerResolver for ConfigOwners {
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            if kind != RESOURCE_KIND || id != self.deployment_id.to_string() {
                return Ok(None);
            }
            Ok(Some(OwnerAttributes {
                owner: vec![self.owner_id],
                members: Vec::new(),
            }))
        })
    }
}

/// One dedup entry: a live reservation or a recorded reply.
enum Entry {
    /// The handler is running (or died between effect and record): later
    /// deliveries wait.
    Pending(Instant),
    /// The recorded reply bytes, replayed without re-reaching the agent.
    Done(Vec<u8>, Instant),
}

/// The bridge's idempotence: a best-effort **in-memory** command-id dedup
/// (ADR-0019 §3 — a durable bridge journal would be the concurrent store
/// ADR-0015 §3 forbids). A duplicate delivery of a completed command
/// replays the recorded reply without re-reaching the agent; a delivery
/// while the first is in flight is retried later. A bridge restart empties
/// the map: a restart mid-turn may re-deliver to the agent (the accepted,
/// documented slice limit — for D2 the harness journal is the authoritative
/// dedup, keyed by the same command id). Entries expire with the stream's
/// duplicate window; the map is capped, and beyond the cap new entries are
/// simply not recorded (the transport's `Nats-Msg-Id` still bounds the
/// duplicates the stream accepts).
pub struct MemoryIdempotency {
    /// The entries.
    entries: Mutex<HashMap<Uuid, Entry>>,
    /// How long an entry lives.
    ttl: Duration,
}

/// The cap on dedup entries; beyond it new commands are not recorded.
const IDEMPOTENCE_CAP: usize = 10_000;

impl MemoryIdempotency {
    /// Builds the dedup, entries expiring with the duplicate window.
    #[must_use]
    pub fn new() -> Self {
        MemoryIdempotency {
            entries: Mutex::new(HashMap::new()),
            ttl: DUPLICATE_WINDOW,
        }
    }

    /// Overrides the entry lifetime (tests use short lifetimes).
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

impl Default for MemoryIdempotency {
    fn default() -> Self {
        MemoryIdempotency::new()
    }
}

impl IdempotencyStore for MemoryIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let ttl = self.ttl;
            entries.retain(|_, entry| {
                let at = match entry {
                    Entry::Pending(at) | Entry::Done(_, at) => *at,
                };
                at.elapsed() < ttl
            });
            match entries.get(&command_id) {
                Some(Entry::Done(bytes, _)) => Ok(CommandBegin::Replay(bytes.clone())),
                Some(Entry::Pending(_)) => Ok(CommandBegin::InProgress),
                None => {
                    if entries.len() < IDEMPOTENCE_CAP {
                        entries.insert(command_id, Entry::Pending(Instant::now()));
                    }
                    Ok(CommandBegin::Fresh)
                }
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            self.entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(command_id, Entry::Done(outcome.to_vec(), Instant::now()));
            Ok(())
        })
    }
}

/// The guard-facing idempotence port: the plain [`MemoryIdempotency`]
/// dedup, plus the replay republication — the handler does not run on a
/// replay, but a client waiting on the reply channel must still get its
/// answer, so a replayed recorded reply is republished on the channel
/// (best-effort, exactly like the fresh path's publish).
pub struct RepublishingIdempotency {
    /// The plain dedup.
    inner: MemoryIdempotency,
    /// The reply channel.
    events: BridgeEvents,
}

impl RepublishingIdempotency {
    /// Wraps the dedup and the reply channel.
    #[must_use]
    pub fn new(inner: MemoryIdempotency, events: BridgeEvents) -> Self {
        RepublishingIdempotency { inner, events }
    }
}

impl IdempotencyStore for RepublishingIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            let begin = self.inner.begin(command_id).await?;
            if let CommandBegin::Replay(bytes) = &begin
                && let Ok(reply) = serde_json::from_slice::<serde_json::Value>(bytes)
            {
                self.events.publish_recorded_reply(&reply).await;
            }
            Ok(begin)
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { self.inner.complete(command_id, outcome).await })
    }
}

/// The command handler: one dispatch per verb onto the relay, with the
/// subject's deployment id as the only deployment id. The reply — ok and
/// honest error alike — is published on the correlated channel, so a
/// caller waiting on `bridge.v0.deployment.<id>.evt.reply` always gets its
/// answer. (Guard-level denials never reach the handler: they are audited,
/// and the caller's bounded wait times out honestly.)
pub struct BridgeHandler {
    /// The relay of this deployment's shape.
    relay: Relay,
    /// The reply/output/status channels.
    events: BridgeEvents,
}

impl BridgeHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(relay: Relay, events: BridgeEvents) -> Self {
        BridgeHandler { relay, events }
    }

    /// Handles one verified command: dispatches it, then publishes the
    /// reply on the correlated channel.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload does not match the verb's
    /// contract or the relay fails; the guard records it as the command's
    /// error reply.
    pub async fn handle(
        &self,
        request: CommandRequest<serde_json::Value>,
    ) -> SharedResult<serde_json::Value> {
        let parts = command::parse_command_subject(&request.subject)
            .ok_or_else(|| format!("`{}` is not a command subject", request.subject))?;
        let command_id = request.command_id;
        let outcome = self
            .dispatch(&parts.verb, command_id, request.envelope.payload)
            .await;
        self.events.reply(command_id, &outcome).await;
        outcome.map_err(Into::into)
    }

    /// The per-verb dispatch onto the relay.
    async fn dispatch(
        &self,
        verb: &str,
        command_id: Uuid,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let malformed = |verb: &str, e: serde_json::Error| {
            format!("the `{verb}` command payload does not match its contract: {e}")
        };
        match verb {
            "message" => {
                let command: MessageCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("message", e))?;
                if command.content.trim().is_empty() {
                    return Err("the message must not be empty".to_string());
                }
                self.relay.message(command_id, command.content).await
            }
            "stop" => {
                let _command: StopCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("stop", e))?;
                self.relay.stop(command_id).await
            }
            other => Err(format!("no handler for the `{other}` command")),
        }
    }
}

/// Ensures the two streams exist: `BRIDGE_CMD` (WorkQueue retention over
/// the umbrella command filter, the platform's duplicate window) and
/// `BRIDGE_EVT` (limits retention over the umbrella event filter — a
/// disconnected caller resumes by re-attaching a durable consumer from its
/// last ack).
///
/// # Errors
///
/// Returns an error when a stream cannot be created or read back.
pub async fn ensure_streams(bus: &EventBus, stream: &str, evt_stream: &str) -> SharedResult<()> {
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(stream, vec![command_filter()?])
                .with_retention(aioverload_events::stream::Retention::WorkQueue)
                .with_duplicate_window(DUPLICATE_WINDOW),
        )
        .await?;
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(
                evt_stream,
                vec![SubjectFilter::new(EVT_FILTER)?],
            )
            .with_retention(aioverload_events::stream::Retention::Limits),
        )
        .await?;
    Ok(())
}

/// The durable pull consumer of this deployment: one durable per
/// deployment on the shared command stream, filtered to the deployment's
/// own command subtree — every command is processed by exactly one bridge.
///
/// # Errors
///
/// Returns an error when the consumer cannot be created.
pub async fn durable_consumer(
    stream: &aioverload_events::stream::Stream,
    durable: &str,
    deployment_id: Uuid,
) -> SharedResult<aioverload_events::stream::Consumer> {
    stream
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            durable,
            Some(deployment_filter(deployment_id)?),
        ))
        .await
}

/// Serves the JetStream durable pull consumer on the WorkQueue command
/// stream — the daemon's command face (async-first, ADR-0013).
///
/// The ack discipline, precisely: only a **guard-source unavailability**
/// naks for redelivery — the proof verifier, the delegation source, the
/// owner resolver, the authorizer, the audit sink or the idempotence store
/// could not answer, so the decision could not be made and the handler
/// never ran. A **handler (relay) error is a final reply and is ACKed**:
/// the honest answer reached the reply channel, and nothing is ever
/// silently re-executed.
///
/// # Errors
///
/// Returns an error when the streams or the consumer cannot be ensured.
#[allow(clippy::too_many_arguments)]
pub async fn serve_durable(
    guard: Arc<CommandGuard>,
    handler: Arc<BridgeHandler>,
    bus: EventBus,
    stream: &str,
    evt_stream: &str,
    durable: &str,
    deployment_id: Uuid,
    ensure: bool,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    if ensure {
        ensure_streams(&bus, stream, evt_stream).await?;
    }
    let stream = bus.jetstream().get_stream(stream).await?;
    let consumer = durable_consumer(&stream, durable, deployment_id).await?;
    Ok(tokio::spawn(async move {
        let handler = move |request: CommandRequest<serde_json::Value>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve_stream(&consumer, handler).await {
            tracing::error!(error = %error, "the durable command face stopped");
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed contract document lives at `contracts/commands.json`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_command_contracts_match_the_code() -> SharedResult<()> {
        let document = serde_json::to_string_pretty(&contract_document())? + "\n";
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CONTRACTS_PATH);
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::write(&path, &document)
                .map_err(|e| format!("writing {} failed: {e}", path.display()))?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                path.display()
            )
        })?;
        assert_eq!(
            committed, document,
            "the committed command contracts drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }

    /// The committed Cedar artifacts live under `contracts/cedar/`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`. The committed
    /// baseline must equal the generator's output over the live contracts.
    #[test]
    fn the_committed_cedar_matches_the_code() -> SharedResult<()> {
        let generated = aioverload_iam::policy_gen::generate(&cedar_route_contracts())?;
        let schema = serde_json::to_string_pretty(&generated.schema)? + "\n";
        let baseline = aioverload_iam::policy_gen::render_baseline(&generated.policies);
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/cedar");
        let schema_path = dir.join("schema.json");
        let baseline_path = dir.join("baseline.cedar");
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("creating {} failed: {e}", dir.display()))?;
            std::fs::write(&schema_path, &schema)
                .map_err(|e| format!("writing {} failed: {e}", schema_path.display()))?;
            std::fs::write(&baseline_path, &baseline)
                .map_err(|e| format!("writing {} failed: {e}", baseline_path.display()))?;
            return Ok(());
        }
        let committed_schema = std::fs::read_to_string(&schema_path).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                schema_path.display()
            )
        })?;
        let committed_baseline = std::fs::read_to_string(&baseline_path).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                baseline_path.display()
            )
        })?;
        assert_eq!(
            committed_schema, schema,
            "the committed Cedar schema drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        assert_eq!(
            committed_baseline, baseline,
            "the committed Cedar baseline drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }

    /// The registry resolves both verbs and denies the rest; both are
    /// owner-gated with the org-admin arm declared.
    #[test]
    fn the_registry_covers_the_two_verbs() -> SharedResult<()> {
        let registry = registry()?;
        let id = Uuid::now_v7();
        for (verb, action) in [
            ("message", "bridge.deployments.message"),
            ("stop", "bridge.deployments.stop"),
        ] {
            let subject =
                command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), verb)?;
            let resolved = registry
                .resolve(&subject)
                .unwrap_or_else(|| panic!("`{verb}` resolves"));
            assert_eq!(resolved.contract.action, action);
            assert_eq!(resolved.contract.resource_kind, RESOURCE_KIND);
            assert!(resolved.contract.who.owner, "`{verb}` is owner-gated");
            assert_eq!(resolved.contract.who.roles, vec!["org-admin".to_string()]);
        }
        let undeclared =
            command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), "steal")?;
        assert!(registry.resolve(&undeclared).is_none());
        Ok(())
    }

    /// The committed baseline parses and carries the owner clause and an
    /// independent org-admin arm for both actions.
    #[test]
    fn the_committed_baseline_loads() -> SharedResult<()> {
        let (_schema, policies) = committed_cedar()?;
        assert_eq!(policies.len(), 2, "one policy per command");
        for policy in &policies {
            assert!(
                policy
                    .cedar
                    .contains("resource.owner.contains(principal.id)"),
                "the owner clause renders: {}",
                policy.cedar
            );
            assert!(
                policy
                    .cedar
                    .contains("principal.roles.contains(\"org-admin\")"),
                "the org-admin arm renders: {}",
                policy.cedar
            );
        }
        Ok(())
    }

    /// The owner resolver answers the configured owner for this deployment
    /// only, and nothing else.
    #[tokio::test]
    async fn the_config_owners_answer_this_deployment_only() {
        let deployment_id = Uuid::now_v7();
        let owner_id = Uuid::now_v7();
        let owners = ConfigOwners::new(deployment_id, owner_id);
        let resolved = owners
            .resolve(RESOURCE_KIND, &deployment_id.to_string())
            .await
            .expect("the resolver answers")
            .expect("this deployment is known");
        assert_eq!(resolved.owner, vec![owner_id]);
        assert!(
            owners
                .resolve(RESOURCE_KIND, &Uuid::now_v7().to_string())
                .await
                .expect("the resolver answers")
                .is_none(),
            "another deployment is unknown"
        );
        assert!(
            owners
                .resolve("Environment", &deployment_id.to_string())
                .await
                .expect("the resolver answers")
                .is_none(),
            "another kind is unknown"
        );
    }

    /// The dedup: first delivery is fresh, an in-flight duplicate waits, a
    /// completed one replays the recorded bytes, and entries expire.
    #[tokio::test]
    async fn the_dedup_replays_and_expires() {
        let dedup = MemoryIdempotency::new().with_ttl(Duration::from_millis(30));
        let id = Uuid::now_v7();
        assert!(matches!(
            dedup.begin(id).await.expect("begins"),
            CommandBegin::Fresh
        ));
        assert!(
            matches!(
                dedup.begin(id).await.expect("begins"),
                CommandBegin::InProgress
            ),
            "a live reservation waits"
        );
        dedup
            .complete(id, b"{\"command_id\":\"x\",\"outcome\":{\"Ok\":true}}")
            .await
            .expect("completes");
        let replay = dedup.begin(id).await.expect("begins");
        let CommandBegin::Replay(bytes) = replay else {
            panic!("a completed command replays");
        };
        assert!(String::from_utf8_lossy(&bytes).contains("\"Ok\":true"));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            matches!(dedup.begin(id).await.expect("begins"), CommandBegin::Fresh),
            "entries expire with the window"
        );
    }
}
