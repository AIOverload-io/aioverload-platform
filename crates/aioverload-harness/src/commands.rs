//! The NATS command face (ADR-0013, ADR-0016): guarded, idempotent
//! session commands on resource-scoped subjects — the messaging twin of
//! the HTTP routes, over the very same operation layer ([`crate::ops`]).
//!
//! # The commands
//!
//! | Subject                                       | Verb      | Action                     | Who                |
//! |-----------------------------------------------|-----------|----------------------------|--------------------|
//! | `harness.v0.session.<id>.cmd.create`          | `create`  | `harness.sessions.create`  | any verified publisher |
//! | `harness.v0.session.<id>.cmd.message`         | `message` | `harness.sessions.message` | owner or org-admin |
//! | `harness.v0.session.<id>.cmd.stop`            | `stop`    | `harness.sessions.stop`    | owner or org-admin |
//!
//! The actions, the resource kind (`HarnessSession`) and the `who` are the
//! HTTP routes' own vocabulary: one Cedar baseline governs both faces, so
//! a policy change bites everywhere at once. One deliberate asymmetry, by
//! design of the proof format: proofs never carry roles, so the org-admin
//! arm — declared for vocabulary parity — stays inert on this face; what
//! remains is the owner arm, resolved fresh (the delegator for a verified
//! agent, ADR-0012). The contracts are committed as data
//! (`contracts/commands.json`, regenerated with `UPDATE_CONTRACTS=1 cargo
//! test`), payload schemas included.
//!
//! # The composition — nothing is duplicated
//!
//! - **Identity, authorization, audit** ride the events crate's
//!   [`CommandGuard`] with production ports to the real iam: proofs verify
//!   against iam's public key ([`IamProofVerifier`]), delegation chains
//!   introspect over iam's API ([`IamCommandDelegations`]), the Cedar
//!   decision runs on the same committed baseline the HTTP guard loads
//!   ([`CedarCommandAuthorizer`]), and decisions land on the platform's
//!   single audit trail ([`CommandAuditBridge`]).
//! - **Ownership is resolved fresh** from the session store through the
//!   guard's own attribute resolver ([`SessionOwners`]) — never from the
//!   payload. A delegated agent evaluates on behalf of its delegator, so
//!   the delegator is both the owner the Cedar clause compares and the
//!   principal `ops::create_session` records.
//! - **Idempotence is the R4A journal's, unchanged.** The guard's
//!   `IdempotencyStore` port is an envelope-level *view* of the same
//!   `session_commands` table ([`StoreIdempotency`]): a completed envelope
//!   replays its recorded reply verbatim, a live one is redelivered later
//!   — and the actual reservation, execution and completion stay inside
//!   [`crate::ops`], keyed by the envelope id. One mechanism, one
//!   executor, whichever face the command arrived on.
//! - **The session id is the subject's**, never the payload's: for
//!   `create` the subject's id IS the caller-generated session id (and the
//!   envelope id is the same value — the idempotence key, ADR-0016); for
//!   `message`/`stop` the envelope id is the distinct command id.
//! - **Lifecycle events fire on real effects only**: an `Executed` create
//!   records the `started` taxonomy anchor and publishes the canonical
//!   `session.v0.started`; replays stay silent. A replayed `message`
//!   re-streams the turn's *stored* events in its reply — the turn never
//!   re-runs.
//!
//! # Serving
//!
//! The daemon serves the **JetStream durable pull consumer** on the
//! `HARNESS_CMD` WorkQueue stream (async-first, ADR-0013): every instance
//! shares the one durable name. Only a guard-source unavailability naks
//! for redelivery; a handler (ops) error is a final reply and is acked —
//! an ops-transient failure is recorded `failed_transient` and retried by
//! the honest republication of the same envelope, never silently
//! re-executed (see [`serve_durable`]).
//!
//! The durable transport has **no public reply channel of its own**: the
//! recorded reply of every processed command travels on the correlated
//! reply subject `harness.v0.session.<id>.evt.reply` (an envelope whose
//! `correlation_id` is the command id) — neither an `_INBOX` (the
//! JetStream publish acknowledgement would race it on stream-captured
//! subjects) nor a lifecycle subject (those carry effects, Executed only).
//! Redelivering the same envelope republishes the recorded reply. A caller
//! that needs a synchronous answer uses the HTTP face (or [`serve_core`]
//! in a deployment that keeps the command subjects out of every stream —
//! the two transports never share a subject set).

use std::sync::Arc;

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
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_iam::audit::{AuditEvent, AuditKind, AuditPublisher};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Actor, Principal, PrincipalKind};
use aioverload_shared::tracing;

use crate::agent_loop::{TurnContext, TurnMessage, run_turn};
use crate::guard::{IamDelegationSource, TokenVerifier};
use crate::http::AppState;
use crate::ops::{self, CreateContent, MessagePlan};
use crate::session::{
    EnvelopeBegin, SessionEvent, SessionEventData, SessionRecord, SessionStatus, SessionStore,
};

/// The subject domain of the harness command face.
pub const DOMAIN: &str = "harness";
/// The subject kind of the harness command face.
pub const KIND: &str = "session";
/// The subject version of the harness command face.
pub const VERSION: Version = Version::V0;
/// The umbrella filter every harness command arrives on.
pub const COMMAND_FILTER: &str = "harness.v0.session.*.cmd.>";
/// The default JetStream stream carrying the durable commands (WorkQueue
/// retention: one command, one consumer group, one execution).
pub const DEFAULT_STREAM: &str = "HARNESS_CMD";
/// The default durable consumer name and core queue group — every harness
/// instance joins the *same* ones, so each command is processed once.
pub const DEFAULT_GROUP: &str = "harness-cmd";
/// The stream's duplicate window: above the publisher's retry horizon, per
/// ADR-0016 (the store stays the authority; `Nats-Msg-Id` is the bounded
/// transport shortcut).
pub const DUPLICATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(900);

/// The `create` command payload: the session's content, nothing else —
/// the session id is the subject's, the owner is the verified principal's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionCommand {
    /// The provider profile from the model catalog, e.g. `mistral`.
    pub provider_profile: String,
    /// The model within the profile, e.g. `mistral-small-latest`.
    pub model: String,
    /// The system prompt every turn runs with; empty means none.
    #[serde(default)]
    pub system_prompt: String,
    /// The sandbox environment the session is bound to, when there is one.
    #[serde(default)]
    pub env_id: Option<Uuid>,
    /// The declared tool names, resolved against the tool registry.
    #[serde(default)]
    pub tools: Vec<String>,
}

/// The `message` command payload: one user message, one turn. The command
/// id is the envelope id; the session id is the subject's.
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
/// policy generator consumes, and the committed document serializes. The
/// actions, kinds and `who` deliberately repeat the HTTP routes': one
/// vocabulary, one baseline, both faces.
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
            verb: "create".to_string(),
            action: "harness.sessions.create".to_string(),
            resource_kind: "HarnessSession".to_string(),
            // any verified publisher may create — exactly the HTTP route's
            // "signed in"; the creator owns what it creates
            who: CommandWho::default(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "message".to_string(),
            action: "harness.sessions.message".to_string(),
            resource_kind: "HarnessSession".to_string(),
            who: owner_or_admin(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "stop".to_string(),
            action: "harness.sessions.stop".to_string(),
            resource_kind: "HarnessSession".to_string(),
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
pub fn command_filter() -> SharedResult<aioverload_events::subject::SubjectFilter> {
    aioverload_events::subject::SubjectFilter::new(COMMAND_FILTER)
}

/// Where the committed contract document lives, relative to the crate
/// root.
pub const CONTRACTS_PATH: &str = "contracts/commands.json";

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema — the messaging
/// face's `openapi.json`, committed at `contracts/commands.json`.
#[must_use]
pub fn contract_document() -> serde_json::Value {
    let schemas: [(&str, schemars::Schema); 3] = [
        ("create", schemars::schema_for!(CreateSessionCommand)),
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
        "service": "harness",
        "domain": DOMAIN,
        "version": "v0",
        "kind": KIND,
        "stream": {
            "name": DEFAULT_STREAM,
            "retention": "workqueue",
            "subjects": [COMMAND_FILTER],
            "duplicate_window_seconds": DUPLICATE_WINDOW.as_secs(),
        },
        "reply_channel": {
            "subject_pattern": "harness.v0.session.<session_id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id and whose payload is the recorded command reply. Deliberately neither an _INBOX (the JetStream publish acknowledgement would race it on stream-captured subjects) nor a lifecycle subject (those carry effects, Executed only): a client subscribes here before publishing and matches its own command id. Best-effort: the store stays the authority, and redelivering the same envelope republishes the recorded reply.",
        },
        "commands": commands,
    })
}

/// The correlated reply subject of one session's commands:
/// `harness.v0.session.<session_id>.evt.reply`.
///
/// # Errors
///
/// Returns an error when the session id does not form a valid subject
/// segment.
pub fn reply_subject(session_id: Uuid) -> SharedResult<Subject> {
    Subject::new(
        DOMAIN,
        Version::V0,
        format!("session.{session_id}.evt.reply"),
    )
}

/// The publisher of the correlated reply channel. Best-effort by design:
/// the store stays the authority — a lost reply event is recovered by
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

    /// Publishes one recorded reply on its session's reply subject,
    /// correlated by the reply's command id. Failures are logged and
    /// dropped — a redelivery of the envelope replays the reply.
    pub async fn publish(&self, session_id: Uuid, reply: &serde_json::Value) {
        let Ok(subject) = reply_subject(session_id) else {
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
}

/// The production proof verifier: iam's public-key PASETO verifier, its
/// claims mapped onto the guard's. Signature and expiry failures are the
/// verifier's; every error is a denial at the guard.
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
/// fallback of the port — a broken chain the parties-only gate refuses
/// surfaces as a fail-closed source error).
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

impl DelegationSource for IamCommandDelegations {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        proof: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<command::CommandDelegation>>> {
        Box::pin(async move {
            let detail = self.source.load(delegation_id, proof).await?;
            Ok(detail.map(|detail| command::CommandDelegation {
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

/// The guard's idempotence port over the R4A journal: an envelope-level
/// view of the very table `ops` arbitrates on. `begin` is read-only (the
/// atomic reservation stays in `ops`, so there is exactly one executor);
/// `complete` records the exact reply for verbatim replay. A guard-level
/// replay republishes the recorded reply on the correlated reply channel —
/// the handler does not run on this path, and a client waiting on the
/// channel must still get its answer.
pub struct StoreIdempotency {
    /// The R4A store.
    store: SessionStore,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl StoreIdempotency {
    /// Wraps the store and the reply channel.
    #[must_use]
    pub fn new(store: SessionStore, replies: ReplyPublisher) -> Self {
        StoreIdempotency { store, replies }
    }
}

impl IdempotencyStore for StoreIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.envelope_begin(command_id).await? {
                EnvelopeBegin::Fresh => Ok(CommandBegin::Fresh),
                EnvelopeBegin::Replay { session_id, reply } => {
                    self.replies.publish(session_id, &reply).await;
                    Ok(CommandBegin::Replay(serde_json::to_vec(&reply).map_err(
                        |e| format!("the recorded reply of {command_id} does not serialize: {e}"),
                    )?))
                }
                EnvelopeBegin::InProgress => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let reply: serde_json::Value = serde_json::from_slice(outcome).map_err(|e| {
                format!("the command reply of {command_id} does not parse for recording: {e}")
            })?;
            self.store.record_reply(command_id, &reply).await
        })
    }
}

/// The production owner resolver: the session store through the guard's
/// own attribute resolver — the same fresh source the HTTP guard's
/// ownership checks use, never the payload.
pub struct SessionOwners {
    /// The store (its `resolve_attributes` reads the creating principal).
    store: SessionStore,
}

impl SessionOwners {
    /// Wraps the store.
    #[must_use]
    pub fn new(store: SessionStore) -> Self {
        SessionOwners { store }
    }
}

impl OwnerResolver for SessionOwners {
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> command::BoxFuture<'a, SharedResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            let attributes = self.store.resolve_attributes(kind, id).await?;
            Ok(attributes.map(|attributes| OwnerAttributes {
                owner: attributes.owner,
                members: attributes.members,
            }))
        })
    }
}

/// The command handler: one dispatch per verb onto [`ops`], with the
/// verified principal as the only identity and the subject's session id as
/// the only session id. Lifecycle events fire on real effects only.
pub struct CommandHandler {
    /// The daemon state (store, events, registry, gate, models, turns).
    state: Arc<AppState>,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl CommandHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(state: Arc<AppState>, replies: ReplyPublisher) -> Self {
        CommandHandler { state, replies }
    }

    /// Handles one verified command: dispatches it, then publishes the
    /// reply — ok and honest error alike — on the correlated channel, so a
    /// client waiting on `harness.v0.session.<id>.evt.reply` always gets
    /// its answer. (Guard-level denials never reach the handler: they are
    /// audited, and the client's bounded wait times out honestly.)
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
        let session_id: Uuid = request.resource_id.parse().map_err(|_| {
            format!(
                "the subject's resource id `{}` is not a uuid",
                request.resource_id
            )
        })?;
        let command_id = request.command_id;
        let outcome = self
            .dispatch(
                &parts.verb,
                session_id,
                command_id,
                request.envelope.payload,
                &request.principal,
            )
            .await;
        let reply = match &outcome {
            Ok(value) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Ok": value },
            }),
            Err(error) => serde_json::json!({
                "command_id": command_id,
                "outcome": { "Err": error },
            }),
        };
        self.replies.publish(session_id, &reply).await;
        outcome.map_err(Into::into)
    }

    /// The per-verb dispatch onto [`ops`]. The reply value is built by the
    /// same constructors the store's reconstruction fallback uses (the
    /// crash window), so a redelivery answers identically whichever path
    /// serves it.
    async fn dispatch(
        &self,
        verb: &str,
        session_id: Uuid,
        command_id: Uuid,
        payload: serde_json::Value,
        principal: &command::EffectivePrincipal,
    ) -> Result<serde_json::Value, String> {
        let malformed = |verb: &str, e: serde_json::Error| {
            format!("the `{verb}` command payload does not match its contract: {e}")
        };
        match verb {
            "create" => {
                let command: CreateSessionCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("create", e))?;
                if command.provider_profile.trim().is_empty() {
                    return Err("the provider profile must not be empty".to_string());
                }
                if command.model.trim().is_empty() {
                    return Err("the model must not be empty".to_string());
                }
                // the same validation the HTTP face runs before the id is
                // claimed: the declared tools resolve, the provider connects
                let tools = self
                    .state
                    .registry
                    .resolve_session_tools(&command.tools)
                    .map_err(|e| e.to_string())?;
                let provider = self
                    .state
                    .models
                    .connect(&command.provider_profile, &command.model)
                    .await
                    .map_err(|e| e.to_string())?;
                let content = CreateContent {
                    session_id,
                    provider_profile: command.provider_profile,
                    model: command.model,
                    system_prompt: command.system_prompt,
                    env_id: command.env_id,
                    tools: tools.iter().map(|tool| tool.name.clone()).collect(),
                    principal_id: principal.id,
                };
                let outcome = ops::create_session(&self.state.store, &content)
                    .await
                    .map_err(|e| e.to_string())?;
                let executed = outcome.was_executed();
                let record = outcome.into_inner();
                if executed {
                    // the command is a second face on the same creation, so it
                    // logs the same line: `ops::create_session` logs nothing
                    // (all three paths share it) and the HTTP faces log in
                    // `http::finish_create`, so this is the one line a
                    // command-made session gets. A replay stays silent; the
                    // system prompt is never logged
                    aioverload_shared::tracing::info!(
                        session = %record.id,
                        provider_profile = %record.provider_profile,
                        model = %record.model,
                        "the session was created"
                    );
                    // real effects only: the provider registration, the
                    // taxonomy anchor and the lifecycle publish — a replay
                    // stays silent
                    self.state
                        .providers
                        .lock()
                        .expect("the provider registry lock")
                        .insert(record.id, provider);
                    let recorded = self
                        .state
                        .events
                        .record(SessionEvent::new(SessionEventData::Started(
                            crate::session::SessionStarted {
                                session_id: record.id,
                                seq: 0,
                                at: chrono::Utc::now(),
                                provider_profile: record.provider_profile.clone(),
                                model: record.model.clone(),
                                tools: record.tools.clone(),
                                principal_id: record.principal_id,
                            },
                        )))
                        .await
                        .map_err(|e| e.to_string())?;
                    if let crate::session::EventAppend::RefusedQuota(limit) = recorded {
                        // a fresh session's counters are zero: only a
                        // misconfigured quota refuses the anchor — explicit,
                        // never silent (ADR-0027 §6)
                        return Err(format!(
                            "the session's started event was refused: session event quota exceeded ({})",
                            limit.config_key()
                        ));
                    }
                    publish_lifecycle(&self.state, &record).await;
                }
                serde_json::to_value(record)
                    .map_err(|e| format!("the create record does not serialize: {e}"))
            }
            "message" => {
                let command: MessageCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("message", e))?;
                if command.content.trim().is_empty() {
                    return Err("the message must not be empty".to_string());
                }
                self.run_message(session_id, command_id, command.content, principal)
                    .await
            }
            "stop" => {
                let _command: StopCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("stop", e))?;
                // the session must exist, so the stop is not a probe
                self.state
                    .store
                    .get_session(session_id)
                    .await
                    .map_err(|e| e.to_string())?;
                let outcome =
                    ops::stop_session(&self.state.store, &self.state.turns, session_id, command_id)
                        .await
                        .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({ "stopped": outcome.into_inner() }))
            }
            other => Err(format!("no handler for the `{other}` command")),
        }
    }

    /// The message verb: the begin (replay or claim) through [`ops`], the
    /// turn run inline on a fresh claim, the completion recorded — and the
    /// reply always carrying the turn's events, stored or fresh.
    async fn run_message(
        &self,
        session_id: Uuid,
        command_id: Uuid,
        content: String,
        principal: &command::EffectivePrincipal,
    ) -> Result<serde_json::Value, String> {
        let session = self
            .state
            .store
            .get_session(session_id)
            .await
            .map_err(|e| e.to_string())?;
        if session.status != SessionStatus::Active {
            return Err(format!(
                "the session `{session_id}` is stopped and accepts no more messages"
            ));
        }
        let turn_id = Uuid::now_v7();
        match ops::begin_message(&self.state.store, session_id, command_id, &content)
            .await
            .map_err(|e| e.to_string())?
        {
            MessagePlan::Replay {
                turn_id,
                outcome,
                events,
            } => {
                // the stored turn, never re-run — the identical reply shape
                // the fresh tail answered (one shared constructor)
                return Ok(ops::message_reply(turn_id, &outcome, &events));
            }
            MessagePlan::Fresh => {}
        }
        let provider = match self.state.provider(&session).await {
            Ok(provider) => provider,
            Err(error) => {
                let reason = format!("{error:?}");
                let _ =
                    ops::fail_message(&self.state.store, command_id, session_id, turn_id, &reason)
                        .await;
                return Err(reason);
            }
        };
        let (live, _receiver) = tokio::sync::broadcast::channel(64);
        let cancel = tokio_util::sync::CancellationToken::new();
        let handle = crate::agent_loop::TurnHandle {
            cancel: cancel.clone(),
            live: live.clone(),
        };
        if self.state.turns.try_register(session_id, handle).is_err() {
            // the command stays retryable: the running turn is another
            // command's, and a redelivery takes over once the session frees
            let _ = ops::fail_message(
                &self.state.store,
                command_id,
                session_id,
                turn_id,
                "the session already runs a turn",
            )
            .await;
            return Err(format!(
                "the session `{session_id}` already runs a turn; stop it first"
            ));
        }
        let context = TurnContext {
            session: session.clone(),
            principal: iam_principal(principal),
            provider,
            // the messaging face holds the publisher's proof, not the
            // caller's bearer: the sandbox tools answer their honest
            // no-credential error on this face (documented)
            bearer: None,
            registry: self.state.registry.clone(),
            gate: self.state.gate.clone(),
            events: self.state.events.clone(),
            limits: self.state.limits,
            live,
        };
        let message = TurnMessage {
            message_id: turn_id,
            content,
        };
        let turns = self.state.turns.clone();
        let outcome = run_turn(context, message, cancel).await;
        turns.remove(session_id);
        let recorded = match &outcome {
            Ok(outcome) => {
                ops::complete_message(
                    &self.state.store,
                    command_id,
                    session_id,
                    turn_id,
                    outcome.reason(),
                )
                .await
            }
            Err(error) => {
                ops::fail_message(
                    &self.state.store,
                    command_id,
                    session_id,
                    turn_id,
                    &error.to_string(),
                )
                .await
            }
        };
        if let Err(error) = recorded {
            tracing::error!(
                error = %error,
                %command_id,
                "the message command's outcome could not be recorded"
            );
        }
        let outcome = outcome.map_err(|e| e.to_string())?;
        let events = ops::turn_events_of(&self.state.store, session_id, turn_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(ops::message_reply(turn_id, outcome.reason(), &events))
    }
}

/// The canonical `session.v0.started` lifecycle publish — best effort,
/// exactly like the HTTP face's.
async fn publish_lifecycle(state: &Arc<AppState>, session: &SessionRecord) {
    let payload = crate::session::lifecycle_started(session);
    let subject = aioverload_events::lifecycle::SESSION_STARTED
        .subject()
        .expect("the lifecycle registry's subject");
    let envelope = EventEnvelope::new(crate::session::SOURCE.to_string(), payload);
    if let Err(error) = state.events.bus().publish(&subject, &envelope).await {
        tracing::warn!(
            error = %error,
            "the canonical session lifecycle event could not be published"
        );
    }
}

/// The iam principal the turn runs as, from the guard's verified effective
/// principal — the delegator for a chain-verified agent (ADR-0012), roles
/// already stripped by the guard.
fn iam_principal(principal: &command::EffectivePrincipal) -> Principal {
    let mut iam = Principal::new(
        principal.id,
        match principal.kind {
            PublisherKind::Human => PrincipalKind::Human,
            PublisherKind::Machine => PrincipalKind::Machine,
            PublisherKind::Agent => PrincipalKind::Agent,
        },
        principal.id.to_string(),
    );
    iam.roles = principal.roles.iter().cloned().collect();
    iam.scopes = principal.scopes.iter().cloned().collect();
    iam.on_behalf_of = principal.on_behalf_of.as_ref().map(|actor| Actor {
        id: actor.id,
        kind: match actor.kind {
            PublisherKind::Human => PrincipalKind::Human,
            PublisherKind::Machine => PrincipalKind::Machine,
            PublisherKind::Agent => PrincipalKind::Agent,
        },
        delegation_id: actor.delegation_id,
    });
    iam
}

/// Ensures the durable command stream exists: WorkQueue retention over the
/// umbrella filter, with the platform's duplicate window.
///
/// # Errors
///
/// Returns an error when the stream cannot be created or read back.
pub async fn ensure_stream(
    bus: &EventBus,
    stream: &str,
) -> SharedResult<aioverload_events::stream::Stream> {
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(stream, vec![command_filter()?])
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

/// Assembles the production guard over the real iam ports and the R4A
/// journal — the one composition both the daemon and the tests use.
#[must_use]
pub fn assemble_guard(
    verifier: TokenVerifier,
    delegations: IamDelegationSource,
    authorizer: Arc<Authorizer>,
    audit: AuditPublisher,
    store: SessionStore,
    replies: ReplyPublisher,
    service: &str,
) -> CommandGuard {
    CommandGuard::new(
        // the contracts are validated constants; a failure here is a
        // build-time bug the unit tests catch
        registry().expect("the committed command contracts are valid"),
        Arc::new(IamProofVerifier::new(verifier)),
        Arc::new(IamCommandDelegations::new(delegations)),
        Arc::new(CedarCommandAuthorizer::new(authorizer)),
        Arc::new(CommandAuditBridge::new(audit, service)),
        Arc::new(StoreIdempotency::new(store.clone(), replies)),
        service,
    )
    .with_owners(Some(Arc::new(SessionOwners::new(store))))
}

/// Serves the core NATS queue group (the request-reply exception): every
/// instance joins the same group, responses travel on the request's
/// `_INBOX` reply subject.
///
/// **Serve core XOR durable on a given subject set, never both.** The two
/// transports answer on each other's reply subjects: a stream capturing
/// the subjects acks every request (the ack races the guard's reply on the
/// caller's inbox), and the core subscriber replies to every durable
/// publish (its reply races the publisher's JetStream ack). The daemon
/// serves durable (async-first, ADR-0013); this core face is for
/// deployments that leave the command subjects out of every stream.
#[must_use]
pub fn serve_core(
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    bus: EventBus,
    group: &str,
) -> tokio::task::JoinHandle<()> {
    let filter = command_filter().expect("the committed command filter parses");
    let group = group.to_string();
    tokio::spawn(async move {
        let handler = move |request: CommandRequest<serde_json::Value>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve(&bus, &filter, &group, handler).await {
            tracing::error!(error = %error, "the core command face stopped");
        }
    })
}

/// Serves the JetStream durable pull consumer on the WorkQueue command
/// stream. This is the daemon's command face (async-first, ADR-0013); see
/// [`serve_core`] for why the two transports never share a subject set.
///
/// The ack discipline, precisely: only a **guard-source unavailability**
/// naks for redelivery — the proof verifier, the delegation source, the
/// owner resolver, the authorizer, the audit sink or the idempotence store
/// could not answer, so the decision could not be made and the handler
/// never ran. A **handler (ops) error is a final reply and is ACKed**: the
/// outcome is recorded — an ops-transient failure as `failed_transient`,
/// which the store retries on the honest republication of the same
/// envelope, a terminal failure as a replay that answers the same error
/// forever. Nothing is ever silently re-executed.
///
/// **Two pull loops share the one durable**, so up to two commands run
/// concurrently: a `message` whose turn runs long never starves the
/// `stop` that ends it (the durable distributes each command to exactly
/// one puller — the one-execution guarantee is unchanged). A `message`
/// handler awaits its turn, so heavier turn concurrency is a documented
/// v0 bound, not a silent behavior.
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
        let mut loops = Vec::with_capacity(2);
        for _ in 0..2 {
            let guard = guard.clone();
            let handler = handler.clone();
            let consumer = consumer.clone();
            loops.push(tokio::spawn(async move {
                let handler = move |request: CommandRequest<serde_json::Value>| {
                    let handler = handler.clone();
                    async move { handler.handle(request).await }
                };
                if let Err(error) = guard.serve_stream(&consumer, handler).await {
                    tracing::error!(error = %error, "a durable command pull loop stopped");
                }
            }));
        }
        for pull in loops {
            let _ = pull.await;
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
    fn the_registry_covers_the_three_verbs() -> SharedResult<()> {
        let registry = registry()?;
        let id = Uuid::now_v7();
        for verb in ["create", "message", "stop"] {
            let subject =
                command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), verb)?;
            let resolved = registry
                .resolve(&subject)
                .unwrap_or_else(|| panic!("`{verb}` resolves"));
            assert_eq!(resolved.resource_id, id.to_string());
            assert!(
                resolved.contract.action.starts_with("harness.sessions."),
                "the action repeats the HTTP vocabulary: {}",
                resolved.contract.action
            );
            assert_eq!(resolved.contract.resource_kind, "HarnessSession");
        }
        let undeclared =
            command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), "steal")?;
        assert!(registry.resolve(&undeclared).is_none());
        Ok(())
    }

    /// The owner-gated verbs carry the HTTP who (org-admin + owner); create
    /// stays open to any verified publisher.
    #[test]
    fn the_who_matches_the_http_routes() {
        for contract in contracts() {
            if contract.verb == "create" {
                assert_eq!(contract.who, CommandWho::default());
            } else {
                assert!(contract.who.owner, "{} is owner-gated", contract.verb);
                assert_eq!(contract.who.roles, vec!["org-admin".to_string()]);
            }
        }
    }
}
