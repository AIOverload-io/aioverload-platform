//! The NATS command face of the workflows service (ADR-0013, ADR-0016):
//! the same five operations as the HTTP face — definition publish,
//! execution start/signal/cancel/query and approval decision — as guarded,
//! journaled, durable commands on resource-scoped subjects, with the
//! correlated reply channel of the launcher pattern.
//!
//! | Subject | Verb | Action | Who |
//! |---------|------|--------|-----|
//! | `workflows.v0.definition.<name>.cmd.publish` | `publish` | `workflows.definitions.publish` | org-admin |
//! | `workflows.v0.execution.<id>.cmd.start` | `start` | `workflows.executions.start` | any verified publisher |
//! | `workflows.v0.execution.<id>.cmd.signal` | `signal` | `workflows.executions.signal` | owner |
//! | `workflows.v0.execution.<id>.cmd.cancel` | `cancel` | `workflows.executions.cancel` | owner |
//! | `workflows.v0.execution.<id>.cmd.get` | `get` | `workflows.executions.get` | owner or member |
//! | `workflows.v0.approval.<id>.cmd.decide` | `decide` | `workflows.approvals.decide` | the assigned approver |
//!
//! Responses travel on `workflows.v0.<kind>.<id>.evt.reply` — a dedicated
//! subject, deliberately neither an `_INBOX` (the JetStream publish
//! acknowledgement would race the reply on stream-captured subjects) nor a
//! lifecycle subject: a client subscribes before publishing and matches its
//! own command id. Best-effort: the journal stays the authority, and a
//! guard-level replay republishes the recorded reply.

use std::sync::Arc;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    self, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandDelegation,
    CommandRegistry, CommandWho, DelegationActor, IdempotencyStore, OwnerAttributes, OwnerResolver,
    ProofMinter, ProofVerifier, PublisherClaims, PublisherKind,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use aioverload_iam::audit::{AuditEvent, AuditKind, AuditPublisher};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Principal, PrincipalKind};
use aioverload_iam::token::TokenVerifier;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::contracts::{DecideApprovalRequest, SignalRequest, StartExecutionRequest};
use crate::guard::IamDelegationSource;
use crate::ops::Ops;
use crate::store::Store;

/// The command domain.
pub const DOMAIN: &str = "workflows";
/// The WorkQueue-retention command stream.
pub const DEFAULT_STREAM: &str = "WORKFLOWS_CMD";
/// The durable consumer name every instance shares.
pub const DEFAULT_DURABLE: &str = "workflows-cmd";
/// The umbrella subject filter of the command face.
pub const COMMAND_FILTER: &str = "workflows.v0.*.*.cmd.>";
/// The subjects the service's own command stream captures — the action
/// commands live on the connector's own stream, so the two consumer groups
/// never overlap on one WorkQueue stream.
pub const COMMAND_STREAM_SUBJECTS: [&str; 3] = [
    "workflows.v0.definition.*.cmd.>",
    "workflows.v0.execution.*.cmd.>",
    "workflows.v0.approval.*.cmd.>",
];
/// The stream's duplicate window: the server minimum, far below the
/// engine-retry interval — the journal stays the dedup authority.
pub const DUPLICATE_WINDOW: std::time::Duration = std::time::Duration::from_millis(100);

/// The empty payload of the `cancel` and `get` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyCommand {}

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes. The
/// actions, kinds and `who` repeat the HTTP routes': one vocabulary, one
/// baseline, both faces.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    let contract =
        |kind: &str, verb: &str, action: &str, resource_kind: &str, roles: &[&str], owner: bool| {
            CommandContract {
                domain: DOMAIN.to_string(),
                version: Version::V0,
                kind: kind.to_string(),
                connector: None,
                verb: verb.to_string(),
                action: action.to_string(),
                resource_kind: resource_kind.to_string(),
                who: CommandWho {
                    roles: roles.iter().map(|role| role.to_string()).collect(),
                    owner,
                    ..CommandWho::default()
                },
            }
        };
    let mut contracts = vec![
        contract(
            "definition",
            "publish",
            "workflows.definitions.publish",
            "WorkflowDefinition",
            &["org-admin"],
            false,
        ),
        contract(
            "execution",
            "start",
            "workflows.executions.start",
            "WorkflowExecution",
            &[],
            false,
        ),
        contract(
            "execution",
            "signal",
            "workflows.executions.signal",
            "WorkflowExecution",
            &["org-admin"],
            true,
        ),
        contract(
            "execution",
            "cancel",
            "workflows.executions.cancel",
            "WorkflowExecution",
            &["org-admin"],
            true,
        ),
        contract(
            "execution",
            "get",
            "workflows.executions.get",
            "WorkflowExecution",
            &["org-admin"],
            true,
        ),
        contract(
            "approval",
            "decide",
            "workflows.approvals.decide",
            "Approval",
            &[],
            true,
        ),
    ];
    // the read action alone widens to the initiator (the members arm); no
    // cancel/signal contract is widened
    contracts
        .iter_mut()
        .find(|contract| contract.verb == "get")
        .expect("the get contract")
        .who
        .members = true;
    contracts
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
pub fn command_filter() -> SharedResult<aioverload_events::subject::SubjectFilter> {
    aioverload_events::subject::SubjectFilter::new(COMMAND_FILTER)
}

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema — the messaging
/// face's `openapi.json`, committed at `contracts/commands.json`.
#[must_use]
pub fn contract_document() -> serde_json::Value {
    let schemas: [(&str, schemars::Schema); 6] = [
        (
            "publish",
            schemars::schema_for!(crate::contracts::PublishDefinitionRequest),
        ),
        ("start", schemars::schema_for!(StartExecutionRequest)),
        ("signal", schemars::schema_for!(SignalRequest)),
        ("cancel", schemars::schema_for!(EmptyCommand)),
        ("get", schemars::schema_for!(EmptyCommand)),
        (
            "decide",
            schemars::schema_for!(crate::contracts::DecideCommand),
        ),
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
        "service": "workflows",
        "domain": DOMAIN,
        "version": "v0",
        "stream": {
            "name": DEFAULT_STREAM,
            "retention": "workqueue",
            "subjects": COMMAND_STREAM_SUBJECTS,
            "duplicate_window_ms": DUPLICATE_WINDOW.as_millis(),
        },
        "reply_channel": {
            "subject_pattern": "workflows.v0.<kind>.<id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id and whose payload is the recorded command reply. Deliberately neither an _INBOX (the JetStream publish acknowledgement would race it on stream-captured subjects) nor a lifecycle subject. Best-effort: the journal stays the authority, and a guard-level replay republishes the recorded reply.",
        },
        "commands": commands,
    })
}

/// Where the committed contract document lives, relative to the workspace
/// root.
pub const CONTRACTS_PATH: &str = "contracts/commands.json";

/// The correlated reply subject of one resource's commands:
/// `workflows.v0.<kind>.<id>.evt.reply`.
///
/// # Errors
///
/// Returns an error when the parts do not form a valid subject.
pub fn reply_subject(kind: &str, resource_id: &str) -> SharedResult<Subject> {
    Subject::new(
        DOMAIN,
        Version::V0,
        format!("{kind}.{resource_id}.evt.reply"),
    )
}

/// The publisher of the correlated reply channel. Best-effort by design:
/// the journal stays the authority — a lost reply event is recovered by
/// redelivering the same envelope (the replay republishes it). The proof
/// is never part of a reply event.
#[derive(Clone)]
pub struct ReplyPublisher {
    /// The bus the replies ride.
    bus: EventBus,
    /// The emitting service, as the envelope source.
    source: String,
}

impl ReplyPublisher {
    /// Wraps the bus.
    #[must_use]
    pub fn new(bus: EventBus, source: impl Into<String>) -> Self {
        ReplyPublisher {
            bus,
            source: source.into(),
        }
    }

    /// Publishes one recorded reply on its reply subject, correlated by the
    /// reply's command id. Failures are logged and dropped — a redelivery
    /// of the envelope replays the reply.
    pub async fn publish(&self, subject: &Subject, reply: &serde_json::Value) {
        let mut envelope = EventEnvelope::new(self.source.clone(), reply.clone());
        if let Some(command_id) = reply
            .get("command_id")
            .and_then(|id| id.as_str())
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            envelope = envelope.with_correlation_id(command_id);
        }
        if let Err(error) = self.bus.publish(subject, &envelope).await {
            tracing::warn!(
                error = %error,
                %subject,
                "a command reply event could not be published; a redelivery of the envelope replays it"
            );
        }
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

/// The production delegation source: iam's introspection over HTTP,
/// presenting the publisher's proof as the read credential (the documented
/// fallback of the port).
pub struct IamCommandDelegations {
    /// The introspection client the HTTP guard already uses.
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
    ) -> command::BoxFuture<'a, SharedResult<Option<CommandDelegation>>> {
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
/// Cedar baseline — the same policies the HTTP guard enforces, so the two
/// faces can never drift apart.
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
    /// The iam audit publisher (the same bus the HTTP guard audits on).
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

/// The guard's idempotence port over the command journal: the atomic
/// reservation lives in the store; a guard-level replay republishes the
/// recorded reply on the correlated channel (the handler does not run on
/// this path, and a client waiting on the channel must still get its
/// answer).
pub struct FaceIdempotency {
    /// The store.
    store: Store,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl FaceIdempotency {
    /// Wraps the store and the reply channel.
    #[must_use]
    pub fn new(store: Store, replies: ReplyPublisher) -> Self {
        FaceIdempotency { store, replies }
    }
}

impl IdempotencyStore for FaceIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.begin(command_id).await? {
                CommandBegin::Fresh => Ok(CommandBegin::Fresh),
                CommandBegin::Replay(outcome) => {
                    if let Some(reply_subject) = self.store.reply_subject_of(command_id).await?
                        && let Ok(subject) =
                            aioverload_events::subject::Subject::parse(&reply_subject)
                        && let Ok(reply) = serde_json::from_slice::<serde_json::Value>(&outcome)
                    {
                        self.replies.publish(&subject, &reply).await;
                    }
                    Ok(CommandBegin::Replay(outcome))
                }
                CommandBegin::InProgress => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { self.store.complete(command_id, outcome).await })
    }
}

/// The production owner resolver: the execution's owner from the projection
/// and the approval's assigned approver from the approval tasks, fresh at
/// decision time — never the payload. The execution's initiator rides as
/// the members arm (an empty set for a pre-column NULL row).
pub struct WorkflowOwners {
    /// The store.
    store: Store,
}

impl WorkflowOwners {
    /// Wraps the store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        WorkflowOwners { store }
    }
}

impl OwnerResolver for WorkflowOwners {
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            let attributes = match kind {
                "WorkflowExecution" => self.store.get_execution(id).await?.map(|row| {
                    (
                        vec![row.owner_id],
                        // the initiator is the members arm; a NULL initiator
                        // (a pre-column row) resolves an EMPTY set — never an
                        // omitted attribute — so legacy rows deny exactly as
                        // before
                        row.initiator_id.into_iter().collect::<Vec<_>>(),
                    )
                }),
                "Approval" => {
                    let approvers = self.store.assigned_approvers(id).await?;
                    if approvers.is_empty() {
                        None
                    } else {
                        Some((approvers, Vec::new()))
                    }
                }
                _ => None,
            };
            Ok(attributes.map(|(owner, members)| OwnerAttributes { owner, members }))
        })
    }
}

/// The same resolver for the HTTP guard (iam's port) — one ownership
/// source, both faces.
impl aioverload_iam::resource::AttributeResolver for WorkflowOwners {
    fn resolve(
        &self,
        kind: &str,
        id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        SharedResult<Option<aioverload_iam::resource::ResourceAttributes>>,
    > {
        let kind = kind.to_string();
        let id = id.to_string();
        Box::pin(async move {
            let attributes = match kind.as_str() {
                "WorkflowExecution" => self.store.get_execution(&id).await?.map(|row| {
                    (
                        vec![row.owner_id],
                        row.initiator_id.into_iter().collect::<Vec<_>>(),
                    )
                }),
                "Approval" => {
                    let approvers = self.store.assigned_approvers(&id).await?;
                    if approvers.is_empty() {
                        None
                    } else {
                        Some((approvers, Vec::new()))
                    }
                }
                _ => None,
            };
            Ok(attributes.map(
                |(owner, members)| aioverload_iam::resource::ResourceAttributes { owner, members },
            ))
        })
    }
}

/// The production proof minter: proofs from iam's real
/// `POST /v0/command-proofs`, minted with the service's own credential —
/// the interpreter's effect commands ride it.
pub struct IamProofMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: reqwest::Url,
    /// The service's credential.
    token: String,
}

impl IamProofMinter {
    /// Builds the minter for an iam API at `iam_base`, presenting `token`
    /// as the service's credential.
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
    ) -> command::BoxFuture<'a, SharedResult<String>> {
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

/// The command handler: one dispatch per (kind, verb) onto
/// [`crate::ops::Ops`], with the verified principal as the actor and the
/// subject's resource id as the only resource. Replies travel on the
/// correlated channel; lifecycle events fire inside the operations on real
/// effects only.
pub struct CommandHandler {
    /// The operation layer (shared with the HTTP face).
    ops: Arc<Ops>,
    /// The store (the reply-subject attachment).
    store: Store,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl CommandHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(ops: Arc<Ops>, store: Store, replies: ReplyPublisher) -> Self {
        CommandHandler {
            ops,
            store,
            replies,
        }
    }

    /// Handles one verified command: dispatches it, then publishes the
    /// reply — ok and honest error alike — on the correlated channel.
    /// (Guard-level denials never reach the handler: they are audited, and
    /// the client's bounded wait times out honestly.)
    ///
    /// # Errors
    ///
    /// Returns an error when the payload does not match the verb's
    /// contract or the operation fails; the guard records it as the
    /// command's error reply.
    pub async fn handle(
        &self,
        request: CommandRequest<serde_json::Value>,
    ) -> SharedResult<serde_json::Value> {
        let parts = command::parse_command_subject(&request.subject)
            .ok_or_else(|| format!("`{}` is not a command subject", request.subject))?;
        let command_id = request.command_id;
        let reply_subject = reply_subject(&parts.kind, &request.resource_id)?;
        self.store
            .attach_reply_subject(command_id, &reply_subject.to_string())
            .await?;
        // `CommandGuard::process` already reserved `command_id` in the
        // journal before invoking this handler; dispatch directly and let
        // the guard record the outcome.
        let outcome = self
            .dispatch(
                &parts.kind,
                &parts.verb,
                &request.resource_id,
                command_id,
                request.envelope.payload,
                &request.principal,
            )
            .await;
        // A transient engine/dependency failure must never be recorded as a
        // Final journal outcome: bubble the marker to `CommandGuard`, which
        // leaves the reservation reclaimable and NAKs the durable delivery.
        if let Err(crate::ops::OpError::Transient(reason)) = &outcome {
            return Err(Box::new(
                aioverload_events::command_guard::TransientCommandError(reason.clone()),
            ));
        }
        let reply = match &outcome {
            Ok(value) => json!({
                "command_id": command_id,
                "outcome": { "Ok": value },
            }),
            Err(error) => json!({
                "command_id": command_id,
                "outcome": { "Err": error.to_string() },
            }),
        };
        self.replies.publish(&reply_subject, &reply).await;
        outcome.map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
    }

    /// The per-verb dispatch onto the operation layer.
    async fn dispatch(
        &self,
        kind: &str,
        verb: &str,
        resource_id: &str,
        command_id: Uuid,
        payload: serde_json::Value,
        principal: &aioverload_events::command::EffectivePrincipal,
    ) -> Result<serde_json::Value, crate::ops::OpError> {
        use crate::ops::OpError;
        let malformed = |verb: &str, e: serde_json::Error| {
            OpError::BadRequest(format!(
                "the `{verb}` command payload does not match its contract: {e}"
            ))
        };
        match (kind, verb) {
            ("definition", "publish") => {
                let command: crate::contracts::PublishDefinitionRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("publish", e))?;
                if command.definition.name != resource_id {
                    return Err(OpError::BadRequest(format!(
                        "the subject names `{}` but the payload publishes `{}`",
                        resource_id, command.definition.name
                    )));
                }
                let published = self
                    .ops
                    .publish_definition(&command.definition, principal.id)
                    .await?;
                serde_json::to_value(published).map_err(|e| OpError::Internal(e.to_string()))
            }
            ("execution", "start") => {
                let mut command: StartExecutionRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("start", e))?;
                if let Some(execution_id) = &command.execution_id
                    && execution_id != resource_id
                {
                    return Err(OpError::BadRequest(format!(
                        "the subject names `{resource_id}` but the payload starts `{execution_id}`"
                    )));
                }
                // anti-spoof: a non-null initiator is accepted only from a
                // machine publisher (the owning services, bounded by proofs
                // and exact ACLs) or when it is the publisher's own id —
                // anything else is a deterministic refusal before any effect
                if let Some(initiator) = command.initiator_id
                    && initiator != principal.id
                    && principal.kind != aioverload_events::command::PublisherKind::Machine
                {
                    return Err(OpError::BadRequest(
                        "the initiator_id must be the publisher's own id (only a machine publisher may name another)"
                            .to_string(),
                    ));
                }
                command.execution_id = Some(resource_id.to_string());
                let started = self.ops.start_execution(&command, principal.id).await?;
                serde_json::to_value(started).map_err(|e| OpError::Internal(e.to_string()))
            }
            ("execution", "signal") => {
                let command: SignalRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("signal", e))?;
                self.ops
                    .signal_execution(resource_id, &command, Some(command_id.to_string()))
                    .await?;
                Ok(json!({ "signalled": resource_id }))
            }
            ("execution", "cancel") => {
                let _command: EmptyCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("cancel", e))?;
                self.ops.cancel_execution(resource_id).await?;
                Ok(json!({ "cancelled": resource_id }))
            }
            ("execution", "get") => {
                let _command: EmptyCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("get", e))?;
                let detail = self.ops.execution_detail(resource_id).await?;
                serde_json::to_value(detail).map_err(|e| OpError::Internal(e.to_string()))
            }
            ("approval", "decide") => {
                let command: crate::contracts::DecideCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("decide", e))?;
                let decision = self
                    .ops
                    .decide_approval(
                        resource_id,
                        &DecideApprovalRequest {
                            step_id: command.step_id,
                            approved: command.approved,
                            comment: command.comment,
                        },
                        principal.id,
                        Some(command_id.to_string()),
                    )
                    .await?;
                serde_json::to_value(decision).map_err(|e| OpError::Internal(e.to_string()))
            }
            _ => Err(OpError::BadRequest(format!(
                "no contract declares `{kind}.{verb}`"
            ))),
        }
    }
}

/// The worker-requiring workflow command port (ADR-0039 §4/§5): owned by
/// the consuming workflows crate and wired by the hosting application.
/// Co-located `api` + `worker` calls `Ops` directly; a split `app-api`
/// hands off over the guarded, journaled JetStream command face below,
/// minting IAM's short-lived command proof with the in-memory caller
/// bearer so the worker verifies the human principal and their roles.
pub trait WorkflowCommandPort: Send + Sync {
    /// Starts (or replays) an execution.
    ///
    /// # Errors
    ///
    /// Returns the operation error.
    fn start_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        request: &'a StartExecutionRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::StartedExecution, crate::ops::OpError>>;

    /// Signals a waiting execution.
    ///
    /// # Errors
    ///
    /// Returns the operation error.
    fn signal_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
        request: &'a SignalRequest,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>>;

    /// Cancels an execution and its children.
    ///
    /// # Errors
    ///
    /// Returns the operation error.
    fn cancel_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>>;

    /// Decides a pending approval.
    ///
    /// # Errors
    ///
    /// Returns the operation error.
    fn decide_approval<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
        request: &'a crate::contracts::DecideApprovalRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::ApprovalDecision, crate::ops::OpError>>;
}

impl WorkflowCommandPort for Ops {
    fn start_execution<'a>(
        &'a self,
        _caller_token: Option<&'a str>,
        caller: Uuid,
        request: &'a StartExecutionRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::StartedExecution, crate::ops::OpError>>
    {
        Box::pin(async move { self.start_execution(request, caller).await })
    }

    fn signal_execution<'a>(
        &'a self,
        _caller_token: Option<&'a str>,
        _caller: Uuid,
        execution_id: &'a str,
        request: &'a SignalRequest,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>> {
        Box::pin(async move { self.signal_execution(execution_id, request, None).await })
    }

    fn cancel_execution<'a>(
        &'a self,
        _caller_token: Option<&'a str>,
        _caller: Uuid,
        execution_id: &'a str,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>> {
        Box::pin(async move { self.cancel_execution(execution_id).await })
    }

    fn decide_approval<'a>(
        &'a self,
        _caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
        request: &'a crate::contracts::DecideApprovalRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::ApprovalDecision, crate::ops::OpError>>
    {
        Box::pin(async move {
            self.decide_approval(execution_id, request, caller, None)
                .await
        })
    }
}

/// The split-`api` [`WorkflowCommandPort`]: publishes the existing guarded,
/// journaled workflows commands and awaits durable acceptance plus the
/// correlated reply — never an in-memory fire-and-forget channel.
///
/// A human caller's bearer stays in this process: it is used only to mint
/// IAM's short-lived, subject+payload-bound proof, so the worker verifies
/// the human principal (and loads their fresh roles through IAM's self-read)
/// rather than trusting a payload id.
/// Start/cancel/decide keep deterministic envelope ids for journaled retry;
/// every `signal` invocation gets a fresh id so two identical signals at
/// separate wait steps are both delivered.
pub struct JetStreamWorkflowCommands {
    bus: EventBus,
    minter: Arc<dyn ProofMinter>,
    iam_url: String,
    source: String,
    bound: std::time::Duration,
}

impl JetStreamWorkflowCommands {
    /// Wraps the bus, the service proof minter (for internal machine calls),
    /// the IAM URL used to mint per-call human proofs, and the reply bound.
    #[must_use]
    pub fn new(
        bus: EventBus,
        minter: Arc<dyn ProofMinter>,
        iam_url: impl Into<String>,
        source: impl Into<String>,
        bound: std::time::Duration,
    ) -> Self {
        Self {
            bus,
            minter,
            iam_url: iam_url.into(),
            source: source.into(),
            bound,
        }
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        resource_id: &str,
        verb: &str,
        payload: serde_json::Value,
        caller: Uuid,
        caller_token: Option<&str>,
    ) -> Result<T, crate::ops::OpError> {
        let command_id = if verb == "signal" {
            Uuid::now_v7()
        } else {
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| crate::ops::OpError::BadRequest(format!("payload: {e}")))?;
            Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_OID,
                format!(
                    "aioverload-app/{kind}/{resource_id}/{verb}/{}",
                    command::payload_hash(&bytes)
                )
                .as_bytes(),
            )
        };
        let subject = command::command_subject(DOMAIN, Version::V0, kind, resource_id, verb)
            .map_err(|e| crate::ops::OpError::BadRequest(e.to_string()))?;
        let reply = reply_subject(kind, resource_id)
            .map_err(|e| crate::ops::OpError::Internal(e.to_string()))?;
        let mut envelope = EventEnvelope::new(self.source.clone(), payload);
        envelope.id = command_id;
        envelope.correlation_id = Some(caller);
        envelope.causation_id = Some(caller);
        let caller_minter;
        let minter = match caller_token {
            Some(token) => {
                caller_minter = IamProofMinter::new(&self.iam_url, token)
                    .map_err(|e| crate::ops::OpError::BadRequest(e.to_string()))?;
                &caller_minter as &dyn ProofMinter
            }
            None => self.minter.as_ref(),
        };
        self.bus
            .publish_command_await_reply(&subject, &reply, &envelope, minter, self.bound)
            .await
            .map_err(|e| classify_command_error(&e.to_string()))
    }
}

fn classify_command_error(message: &str) -> crate::ops::OpError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("already published")
        || lower.contains("exists with different content")
        || lower.contains("already owns")
        || lower.contains("conflict")
        || lower.contains("already decided")
        || lower.contains("no pending approval")
    {
        crate::ops::OpError::Conflict(message.to_string())
    } else if lower.contains("no execution") || lower.contains("not found") {
        crate::ops::OpError::NotFound(message.to_string())
    } else if lower.contains("no definition")
        || lower.contains("invalid")
        || lower.contains("must be")
        || lower.contains("does not match")
    {
        crate::ops::OpError::BadRequest(message.to_string())
    } else {
        crate::ops::OpError::Internal(message.to_string())
    }
}

impl WorkflowCommandPort for JetStreamWorkflowCommands {
    fn start_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        request: &'a StartExecutionRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::StartedExecution, crate::ops::OpError>>
    {
        Box::pin(async move {
            let execution_id = request
                .execution_id
                .clone()
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let mut request = request.clone();
            request.execution_id = Some(execution_id.clone());
            request.initiator_id = Some(caller);
            let payload = serde_json::to_value(&request)
                .map_err(|e| crate::ops::OpError::BadRequest(e.to_string()))?;
            self.call(
                "execution",
                &execution_id,
                "start",
                payload,
                caller,
                caller_token,
            )
            .await
        })
    }

    fn signal_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
        request: &'a SignalRequest,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>> {
        Box::pin(async move {
            let payload = serde_json::to_value(request)
                .map_err(|e| crate::ops::OpError::BadRequest(e.to_string()))?;
            self.call::<serde_json::Value>(
                "execution",
                execution_id,
                "signal",
                payload,
                caller,
                caller_token,
            )
            .await
            .map(|_| ())
        })
    }

    fn cancel_execution<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
    ) -> command::BoxFuture<'a, Result<(), crate::ops::OpError>> {
        Box::pin(async move {
            self.call::<serde_json::Value>(
                "execution",
                execution_id,
                "cancel",
                json!({}),
                caller,
                caller_token,
            )
            .await
            .map(|_| ())
        })
    }

    fn decide_approval<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller: Uuid,
        execution_id: &'a str,
        request: &'a crate::contracts::DecideApprovalRequest,
    ) -> command::BoxFuture<'a, Result<crate::contracts::ApprovalDecision, crate::ops::OpError>>
    {
        Box::pin(async move {
            let payload = serde_json::to_value(crate::contracts::DecideCommand {
                step_id: request.step_id.clone(),
                approved: request.approved,
                comment: request.comment.clone(),
            })
            .map_err(|e| crate::ops::OpError::BadRequest(e.to_string()))?;
            self.call(
                "approval",
                execution_id,
                "decide",
                payload,
                caller,
                caller_token,
            )
            .await
        })
    }
}

/// The command stream, ensured (WorkQueue retention).
///
/// # Errors
///
/// Returns an error when the stream cannot be ensured.
pub async fn ensure_stream(
    bus: &EventBus,
    stream: &str,
) -> SharedResult<aioverload_events::stream::Stream> {
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(
                stream,
                COMMAND_STREAM_SUBJECTS
                    .iter()
                    .map(aioverload_events::subject::SubjectFilter::new)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("the command stream subjects: {e}"))?,
            )
            .with_retention(aioverload_events::stream::Retention::WorkQueue)
            .with_duplicate_window(DUPLICATE_WINDOW),
        )
        .await
}

/// The durable pull consumer every instance shares.
///
/// # Errors
///
/// Returns an error when the consumer cannot be created.
pub async fn durable_consumer(
    stream: &aioverload_events::stream::Stream,
    durable: &str,
) -> SharedResult<aioverload_events::stream::Consumer> {
    stream
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            durable,
            Some(command_filter()?),
        ))
        .await
}

/// Fresh human roles from IAM's `GET /v0/principals/{id}` self-read,
/// presenting the verified command proof as the bearer (ADR-0016: roles
/// never ride the proof). Disabled principals read as `None` (deny).
struct IamHumanRoles(crate::guard::IamPrincipalSource);

impl aioverload_events::command::HumanRoleSource for IamHumanRoles {
    fn roles<'a>(
        &'a self,
        principal_id: Uuid,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<Vec<String>>>> {
        Box::pin(async move {
            Ok(self
                .0
                .load(principal_id, proof)
                .await?
                .filter(|record| !record.disabled)
                .map(|record| record.roles))
        })
    }
}

/// Assembles the production guard over the real iam ports and the command
/// journal — the one composition both the daemon and the tests use.
#[must_use]
pub fn assemble_guard(
    verifier: TokenVerifier,
    delegations: IamDelegationSource,
    authorizer: Arc<Authorizer>,
    audit: AuditPublisher,
    store: Store,
    replies: ReplyPublisher,
    service: &str,
) -> CommandGuard {
    let human_roles = crate::guard::IamPrincipalSource::new(
        delegations.base().as_str(),
        delegations.connect_timeout(),
        delegations.timeout(),
    )
    .ok()
    .map(|source| {
        Arc::new(IamHumanRoles(source)) as Arc<dyn aioverload_events::command::HumanRoleSource>
    });
    CommandGuard::new(
        // the contracts are validated constants; a failure here is a
        // build-time bug the unit tests catch
        registry().expect("the committed command contracts are valid"),
        Arc::new(IamProofVerifier::new(verifier)),
        Arc::new(IamCommandDelegations::new(delegations)),
        Arc::new(CedarCommandAuthorizer::new(authorizer)),
        Arc::new(CommandAuditBridge::new(audit, service)),
        Arc::new(FaceIdempotency::new(store.clone(), replies)),
        service,
    )
    .with_owners(Some(Arc::new(WorkflowOwners::new(store))))
    .with_human_roles(human_roles)
}

/// Serves the JetStream durable pull consumer on the WorkQueue command
/// stream — the daemon's command face (async-first, ADR-0013). The core
/// request-reply face is deliberately not served: the command subjects
/// live on a stream, and the two transports answering on each other's
/// reply subjects would race (the publish acknowledgement against the
/// reply).
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve_durable(
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    bus: EventBus,
    stream: &str,
    durable: &str,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    let stream = ensure_stream(&bus, stream).await?;
    let consumer = durable_consumer(&stream, durable).await?;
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

    /// The registry resolves every declared verb and denies the rest — and
    /// the actions repeat the HTTP vocabulary, so the committed Cedar
    /// baseline governs both faces.
    #[test]
    fn the_registry_covers_the_six_verbs() -> SharedResult<()> {
        let registry = registry()?;
        let id = Uuid::now_v7();
        for (kind, verb) in [
            ("definition", "publish"),
            ("execution", "start"),
            ("execution", "signal"),
            ("execution", "cancel"),
            ("execution", "get"),
            ("approval", "decide"),
        ] {
            let subject =
                command::command_subject(DOMAIN, Version::V0, kind, id.to_string(), verb)?;
            let resolved = registry
                .resolve(&subject)
                .unwrap_or_else(|| panic!("`{kind}.{verb}` resolves"));
            assert_eq!(resolved.resource_id, id.to_string());
            assert!(
                resolved.contract.action.starts_with("workflows."),
                "the action repeats the HTTP vocabulary: {}",
                resolved.contract.action
            );
        }
        let undeclared =
            command::command_subject(DOMAIN, Version::V0, "execution", id.to_string(), "steal")?;
        assert!(registry.resolve(&undeclared).is_none());
        Ok(())
    }

    /// The who matches the HTTP routes: publish is administrative, start
    /// stays open to any verified publisher, the rest gate on the owner —
    /// and only the read action widens to the initiator (the members arm).
    #[test]
    fn the_who_matches_the_http_routes() {
        for contract in contracts() {
            match contract.verb.as_str() {
                "publish" => assert_eq!(contract.who.roles, vec!["org-admin".to_string()]),
                "start" => assert_eq!(contract.who, CommandWho::default()),
                "get" => {
                    assert!(contract.who.owner, "get is owner-gated");
                    assert!(
                        contract.who.members,
                        "get alone widens to the initiator (the members arm)"
                    );
                }
                _ => {
                    assert!(contract.who.owner, "{} is owner-gated", contract.verb);
                    assert!(
                        !contract.who.members,
                        "{} never widens to the members arm",
                        contract.verb
                    );
                }
            }
        }
    }
}
