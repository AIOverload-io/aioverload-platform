//! The NATS command face of the workitems service (ADR-0013, ADR-0025 §9):
//! the same operations as the HTTP face — item create/get/edit/reparent/
//! assign/decide/transition — as guarded, journaled, durable commands on
//! resource-scoped subjects, with correlated replies and the shared command
//! journal. The handlers are thin adapters over [`crate::ops::Ops`].

use std::sync::Arc;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    self, BoxFuture, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandDelegation,
    CommandRegistry, CommandWho, DelegationActor, EffectivePrincipal, IdempotencyStore,
    ProofMinter, ProofVerifier, PublisherClaims, PublisherKind, command_subject,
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
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::{
    AssignItemRequest, CreateItemRequest, DecideRequest, EditItemRequest, ReparentRequest,
    TransitionRequest,
};
use crate::guard::IamDelegationSource;
use crate::ops::{OpError, Ops};
use crate::store::Store;

/// The command domain.
pub const DOMAIN: &str = "workitems";
/// The WorkQueue-retention command stream.
pub const DEFAULT_STREAM: &str = "WORKITEMS_CMD";
/// The durable consumer name every instance shares.
pub const DEFAULT_DURABLE: &str = "workitems-cmd";
/// The umbrella subject filter of the command face.
pub const COMMAND_FILTER: &str = "workitems.v0.item.*.cmd.>";
/// The service name traces, events and audit carry.
pub const SERVICE: &str = "workitems-service";

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    let contract = |verb: &str, action: &str, roles: &[&str], owner: bool| CommandContract {
        domain: DOMAIN.to_string(),
        version: Version::V0,
        kind: "item".to_string(),
        connector: None,
        verb: verb.to_string(),
        action: action.to_string(),
        resource_kind: "WorkItem".to_string(),
        who: CommandWho {
            roles: roles.iter().map(|role| role.to_string()).collect(),
            owner,
            ..CommandWho::default()
        },
    };
    vec![
        contract("create", "workitems.items.create", &[], false),
        contract("get", "workitems.items.get", &[], true),
        contract("edit", "workitems.items.edit", &["org-admin"], true),
        contract("reparent", "workitems.items.edit", &["org-admin"], true),
        contract("assign", "workitems.items.assign", &["org-admin"], true),
        contract("decide", "workitems.items.decide", &["org-admin"], true),
        contract(
            "transition",
            "workitems.items.transition",
            &["org-admin"],
            true,
        ),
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

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema.
#[must_use]
pub fn contract_document() -> Value {
    let schemas: [(&str, schemars::Schema); 7] = [
        ("create", schemars::schema_for!(CreateItemRequest)),
        ("get", schemars::schema_for!(EmptyCommand)),
        ("edit", schemars::schema_for!(EditItemRequest)),
        ("reparent", schemars::schema_for!(ReparentRequest)),
        ("assign", schemars::schema_for!(AssignItemRequest)),
        ("decide", schemars::schema_for!(DecideRequest)),
        ("transition", schemars::schema_for!(TransitionRequest)),
    ];
    let commands: Vec<Value> = contracts()
        .iter()
        .map(|contract| {
            let schema = schemas
                .iter()
                .find(|(verb, _)| *verb == contract.verb)
                .map(|(_, schema)| schema.clone())
                .unwrap_or_default();
            json!({
                "subject_filter": contract.filter().map(|f| f.to_string()).unwrap_or_default(),
                "verb": contract.verb,
                "action": contract.action,
                "resource_kind": contract.resource_kind,
                "who": contract.who,
                "payload_schema": schema,
            })
        })
        .collect();
    json!({
        "service": SERVICE,
        "domain": DOMAIN,
        "version": "v0",
        "stream": {
            "name": DEFAULT_STREAM,
            "retention": "workqueue",
            "subjects": [COMMAND_FILTER],
        },
        "reply_channel": {
            "subject_pattern": "workitems.v0.item.<id>.evt.reply",
            "description": "The correlated reply of every processed command, as an envelope whose correlation_id is the command id. Best-effort: the journal stays the authority.",
        },
        "commands": commands,
    })
}

/// The empty payload of the `get` command.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct EmptyCommand {}

/// The correlated reply subject of one item's commands:
/// `workitems.v0.item.<id>.evt.reply`.
///
/// # Errors
///
/// Returns an error when the parts do not form a valid subject.
pub fn reply_subject(resource_id: &str) -> SharedResult<Subject> {
    Subject::new(DOMAIN, Version::V0, format!("item.{resource_id}.evt.reply"))
}

/// The publisher of the correlated reply channel. Best-effort by design: the
/// journal stays the authority.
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
    /// reply's command id. Failures are logged and dropped.
    pub async fn publish(&self, subject: &Subject, reply: &Value) {
        let mut envelope = EventEnvelope::new(self.source.clone(), reply.clone());
        if let Some(command_id) = reply
            .get("command_id")
            .and_then(|id| id.as_str())
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            envelope = envelope.with_correlation_id(command_id);
        }
        if let Err(error) = self.bus.publish(subject, &envelope).await {
            tracing::warn!(error = %error, %subject, "a command reply event could not be published; a redelivery of the envelope replays it");
        }
    }
}

/// The production proof verifier: iam's public-key PASETO verifier.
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

/// Maps the events vocabulary back onto iam's principal kind.
fn principal_kind(kind: PublisherKind) -> PrincipalKind {
    match kind {
        PublisherKind::Human => PrincipalKind::Human,
        PublisherKind::Machine => PrincipalKind::Machine,
        PublisherKind::Agent => PrincipalKind::Agent,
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

/// The production audit sink: command decisions become iam audit events.
pub struct CommandAuditBridge {
    /// The iam audit publisher.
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
            self.publisher.publish(&audit).await
        })
    }
}

/// The guard's idempotence port over the shared journal: a guard-level
/// replay republishes the recorded reply on the correlated channel.
pub struct FaceIdempotency {
    /// The store.
    store: Store,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl IdempotencyStore for FaceIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.begin(command_id).await? {
                CommandBegin::Fresh => Ok(CommandBegin::Fresh),
                CommandBegin::Replay(outcome) => {
                    if let Some(reply_subject) = self.store.outcome_subject_of(command_id).await?
                        && let Ok(subject) = Subject::parse(&reply_subject)
                        && let Ok(reply) = serde_json::from_slice::<Value>(&outcome)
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
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { self.store.complete(command_id, outcome).await })
    }
}

/// The production attribute resolver (ADR-0029 §4): the owning service's
/// one source for both faces — an item's reporter and a project's owner
/// and members, fresh at decision time from workitems' own tables, never
/// the payload. The kind dispatch mirrors iam-server's resolver and
/// workflows' `WorkflowOwners` (one resolver, every kind the service
/// owns); unknown kinds resolve `None` — the guard denies.
///
/// The WorkItem arm stays members-empty in v1 (ADR-0029 §4 **as amended
/// by the M1 review**: a resolver may return members only for a kind
/// whose generated schema declares the attribute — no WorkItem contract
/// carries `who.members`, so an undeclared non-empty members set would
/// be a Cedar conformance error denying the whole decision). The arm
/// starts carrying the item's project members only if a future item
/// contract declares the members arm.
pub struct WorkitemsOwners {
    /// The store.
    store: Store,
}

impl WorkitemsOwners {
    /// Wraps the store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        WorkitemsOwners { store }
    }
}

impl aioverload_events::command::OwnerResolver for WorkitemsOwners {
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<aioverload_events::command::OwnerAttributes>>> {
        Box::pin(async move {
            let attributes = match kind {
                // the item's owners are its reporter; members stay empty
                // (the M1 amendment above)
                "WorkItem" => self
                    .store
                    .item(
                        Uuid::parse_str(id)
                            .map_err(|e| format!("the item id `{id}` is not a UUID: {e}"))?,
                    )
                    .await?
                    .map(|item| (vec![item.reporter_id], Vec::new())),
                // the project's owner arm is its owner, the members arm its
                // member rows (the owner is never duplicated among them)
                "Project" => self
                    .store
                    .project_attributes(
                        Uuid::parse_str(id)
                            .map_err(|e| format!("the project id `{id}` is not a UUID: {e}"))?,
                    )
                    .await?
                    .map(|project| (vec![project.owner_id], project.members)),
                _ => None,
            };
            Ok(attributes.map(
                |(owner, members)| aioverload_events::command::OwnerAttributes { owner, members },
            ))
        })
    }
}

/// The same resolver for the HTTP guard (iam's port) — one ownership source,
/// both faces.
impl aioverload_iam::resource::AttributeResolver for WorkitemsOwners {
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
                // the item's owners are its reporter; members stay empty
                // (the M1 amendment on the struct's doc)
                "WorkItem" => self
                    .store
                    .item(
                        Uuid::parse_str(&id)
                            .map_err(|e| format!("the item id `{id}` is not a UUID: {e}"))?,
                    )
                    .await?
                    .map(|item| (vec![item.reporter_id], Vec::new())),
                // the project's owner arm is its owner, the members arm its
                // member rows (the owner is never duplicated among them)
                "Project" => self
                    .store
                    .project_attributes(
                        Uuid::parse_str(&id)
                            .map_err(|e| format!("the project id `{id}` is not a UUID: {e}"))?,
                    )
                    .await?
                    .map(|project| (vec![project.owner_id], project.members)),
                _ => None,
            };
            Ok(attributes.map(
                |(owner, members)| aioverload_iam::resource::ResourceAttributes { owner, members },
            ))
        })
    }
}

/// The production proof minter: proofs from iam's real
/// `POST /v0/command-proofs`, minted with the service's own credential.
pub struct IamProofMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: reqwest::Url,
    /// The service's credential.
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
            let body: Value = response.json().await?;
            Ok(body["proof"]
                .as_str()
                .ok_or_else(|| "iam's response carried no proof".to_string())?
                .to_string())
        })
    }
}

/// The command handler: one dispatch per verb onto [`crate::ops::Ops`], with
/// the verified principal as the actor and the subject's resource id as the
/// only resource.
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

    /// Handles one verified command: dispatches it, then publishes the reply.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload does not match the verb's contract
    /// or the operation fails; the guard records it as the command's error
    /// reply.
    pub async fn handle(&self, request: CommandRequest<Value>) -> SharedResult<Value> {
        let parts = command::parse_command_subject(&request.subject)
            .ok_or_else(|| format!("`{}` is not a command subject", request.subject))?;
        let command_id = request.command_id;
        let reply_subject = reply_subject(&request.resource_id)?;
        self.store
            .attach_outcome_subject(command_id, &reply_subject.to_string())
            .await?;
        let outcome = self
            .dispatch(
                &parts.verb,
                &request.resource_id,
                request.envelope.payload,
                request.principal,
            )
            .await;
        let reply = match &outcome {
            Ok(value) => json!({ "command_id": command_id, "outcome": { "Ok": value } }),
            Err(error) => json!({ "command_id": command_id, "outcome": { "Err": error } }),
        };
        self.replies.publish(&reply_subject, &reply).await;
        outcome.map_err(Into::into)
    }

    /// The per-verb dispatch onto the operation layer.
    async fn dispatch(
        &self,
        verb: &str,
        resource_id: &str,
        payload: Value,
        principal: EffectivePrincipal,
    ) -> Result<Value, String> {
        let malformed = |verb: &str, e: serde_json::Error| {
            format!("the `{verb}` command payload does not match its contract: {e}")
        };
        let id = Uuid::parse_str(resource_id)
            .map_err(|e| format!("the item id `{resource_id}` is not a UUID: {e}"))?;
        let actor = principal.id;
        match verb {
            "create" => {
                let mut command: CreateItemRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("create", e))?;
                command.id = Some(id);
                let item = self
                    .ops
                    .create_item(&command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "get" => {
                let (item, proposals, activity, attempts) =
                    self.ops.item_detail(id).await.map_err(op_err)?;
                serde_json::to_value(
                    json!({ "item": item, "proposals": proposals, "activity": activity, "attempts": attempts }),
                )
                .map_err(|e| e.to_string())
            }
            "edit" => {
                let command: EditItemRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("edit", e))?;
                let item = self
                    .ops
                    .edit_item(id, &command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "reparent" => {
                let command: ReparentRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("reparent", e))?;
                let item = self
                    .ops
                    .reparent_item(id, &command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "assign" => {
                let command: AssignItemRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("assign", e))?;
                // the NATS face has no caller bearer to introspect with: it
                // presents the service token, whose principal holds the
                // least-privilege `delegation-reader` role iam's introspection
                // route admits (ADR-0025 amendment)
                let item = self
                    .ops
                    .assign_item(id, &command, actor, &self.ops.start.service_token())
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "decide" => {
                let command: DecideRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("decide", e))?;
                // the human-only rule (ADR-0025 §7) is enforced in the ops
                // layer, shared with the HTTP face and audited there
                let item = self
                    .ops
                    .decide_item(
                        id,
                        &command,
                        actor,
                        principal_kind(principal.kind),
                        principal.on_behalf_of.is_some(),
                    )
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "transition" => {
                let command: TransitionRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("transition", e))?;
                let item = self
                    .ops
                    .transition_item(id, &command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            _ => Err(format!("no contract declares `item.{verb}`")),
        }
    }
}

/// Maps an operation error onto the command's error reply.
fn op_err(error: OpError) -> String {
    error.to_string()
}

/// Assembles the production guard over the real iam ports and the shared
/// command journal.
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
    CommandGuard::new(
        registry().expect("the committed command contracts are valid"),
        Arc::new(IamProofVerifier::new(verifier)),
        Arc::new(IamCommandDelegations::new(delegations)),
        Arc::new(CedarCommandAuthorizer::new(authorizer)),
        Arc::new(CommandAuditBridge::new(audit, service)),
        Arc::new(FaceIdempotency {
            store: store.clone(),
            replies: replies.clone(),
        }),
        service,
    )
    .with_owners(Some(Arc::new(WorkitemsOwners::new(store))))
}

/// The command stream, ensured (WorkQueue retention).
///
/// # Errors
///
/// Returns an error when the stream cannot be ensured.
pub async fn ensure_stream(bus: &EventBus) -> SharedResult<aioverload_events::stream::Stream> {
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(
                DEFAULT_STREAM,
                vec![aioverload_events::subject::SubjectFilter::new(
                    COMMAND_FILTER,
                )?],
            )
            .with_retention(aioverload_events::stream::Retention::WorkQueue)
            .with_duplicate_window(std::time::Duration::from_millis(100)),
        )
        .await
}

/// Serves the JetStream durable pull consumer on the WorkQueue command
/// stream.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve_durable(
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    bus: EventBus,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    let stream = ensure_stream(&bus).await?;
    let consumer = stream
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            DEFAULT_DURABLE,
            Some(aioverload_events::subject::SubjectFilter::new(
                COMMAND_FILTER,
            )?),
        ))
        .await?;
    Ok(tokio::spawn(async move {
        let handler = move |request: CommandRequest<Value>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve_stream(&consumer, handler).await {
            tracing::error!(error = %error, "the durable command face stopped");
        }
    }))
}

/// The command subject of one item verb.
///
/// # Errors
///
/// Returns an error when the parts do not form a valid subject.
pub fn item_command_subject(id: Uuid, verb: &str) -> SharedResult<Subject> {
    command_subject(DOMAIN, Version::V0, "item", id.to_string(), verb)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed command document lives at `contracts/commands.json`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_command_document_matches_the_code() -> SharedResult<()> {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("contracts/commands.json");
        let rendered = serde_json::to_string_pretty(&contract_document())? + "\n";
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::write(&path, &rendered)?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(&path).map_err(|e| {
            format!("contracts/commands.json is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test")
        })?;
        assert_eq!(
            committed, rendered,
            "the committed command document drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }
}
