//! The NATS command face (ADR-0013, ADR-0016): guarded, idempotent run
//! commands on resource-scoped subjects — the messaging twin of the HTTP
//! routes, over the very same operation layer.
//!
//! # The commands
//!
//! | Subject                                  | Verb     | Action                   | Who                    |
//! |------------------------------------------|----------|--------------------------|------------------------|
//! | `launcher.v0.run.<run_id>.cmd.create`    | `create` | `launcher.agents.create` | any verified publisher |
//! | `launcher.v0.run.<run_id>.cmd.stop`      | `stop`   | `launcher.agents.stop`   | owner or org-admin     |
//!
//! The actions, the resource kind (`LauncherRun`) and the `who` are the
//! HTTP routes' own vocabulary: one Cedar baseline governs both faces, so
//! a policy change bites everywhere at once. Proofs never carry roles: for
//! a direct human publisher the guard loads fresh roles from IAM's
//! `GET /v0/principals/{id}` self-read (with the proof as the credential),
//! so the `org-admin` arm works on this face too; machine proofs and
//! delegated agent chains carry no roles, and the owner arm is resolved
//! fresh from the run store. The contracts are committed as data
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
//! - **Ownership is resolved fresh** from the run store ([`RunOwners`]) —
//!   never from the payload. A delegated agent evaluates on behalf of its
//!   delegator (ADR-0012).
//! - **Idempotence is the R3A store's, unchanged.** The guard's
//!   `IdempotencyStore` port is an envelope-level *view* of the same
//!   `run_commands` table ([`StoreIdempotency`]): a completed envelope
//!   replays its recorded reply verbatim, a live one is redelivered later —
//!   and the actual reservation, execution and completion stay inside
//!   [`crate::launch`], keyed by the run id (create) or the command id
//!   (stop). One mechanism, one executor, whichever face the command
//!   arrived on.
//! - **The run id is the subject's**, never the payload's. For `create`
//!   the client sets the envelope id to the run id (ADR-0016: caller-
//!   generated resource ids), so the envelope-level and run-level
//!   idempotence coincide; for `stop` the envelope id is the command id.
//! - **Lifecycle events fire on real effects only**: the pipeline
//!   publishes `agent.v0.launched`/`run.v0.completed` inside the executed
//!   path; a replayed command never reaches it.
//!
//! # The publisher's credential, honestly
//!
//! A command carries a short-lived, subject+payload-bound proof, never the
//! publisher's bearer token. When a split `app-api` handles a human HTTP
//! request, it mints that proof with the caller's in-memory bearer, so the
//! proof's verified subject is the human (whose roles the guard loads fresh
//! from IAM at decision time through `HumanRoleSource`, never from the
//! proof), and the **run belongs to that verified human** (`owner_id`,
//! identical to the co-located HTTP face). The launch pipeline's delegation
//! mint and sandbox leg use **the launcher's own service credential**
//! (`sandbox.service_token`, no new secret): the environment is service-owned
//! (`service_owned_env = true`) and torn down with that service credential,
//! while the run owner and command-proof principal stay the verified human.
//! On the direct HTTP face (including co-located `api` + `worker`), the
//! caller's bearer drives `Launcher::launch`/`stop` in memory, so the
//! environment and any `AgentDeployment` bridge composition are caller-owned.
//!
//! # Serving
//!
//! The daemon serves the **JetStream durable pull consumer** on the
//! `LAUNCHER_CMD` WorkQueue stream (async-first, ADR-0013): every instance
//! shares the one durable name. Only a guard-source unavailability naks
//! for redelivery; a handler (ops) error is a final reply and is acked —
//! an ops-transient failure is recorded `failed_transient` and retried by
//! the honest republication of the same envelope, never silently
//! re-executed (see [`serve_durable`]).
//!
//! The durable transport has **no public reply channel**: the recorded
//! reply of a command is consultable by redelivering the same envelope —
//! the idempotent replay answers it verbatim — while observable *effects*
//! travel as the lifecycle events (`launcher.v0.run.*`). A caller that
//! needs the result synchronously uses the HTTP face (or [`serve_core`]
//! in a deployment that keeps the command subjects out of every stream —
//! the two transports never share a subject set, each would answer on the
//! other's reply subject). The committed contract document is
//! [`contract_document`].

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
use aioverload_iam::audit::{AuditEvent, AuditKind, AuditSink};
use aioverload_iam::authorizer::{AuthContext, Authorizer, Resource};
use aioverload_iam::principal::{Principal, PrincipalKind};
use aioverload_shared::tracing;

use crate::guard::{IamDelegationSource, TokenVerifier};
use crate::launch::{CommandError, Launcher, RunCommandPort};
use crate::state::{EnvelopeBegin, Store};

/// The subject domain of the launcher command face.
pub const DOMAIN: &str = "launcher";
/// The subject kind of the launcher command face.
pub const KIND: &str = "run";
/// The subject version of the launcher command face.
pub const VERSION: Version = Version::V0;
/// The umbrella filter every launcher command arrives on.
pub const COMMAND_FILTER: &str = "launcher.v0.run.*.cmd.>";
/// The default JetStream stream carrying the durable commands
/// (WorkQueue retention: one command, one consumer group, one execution).
pub const DEFAULT_STREAM: &str = "LAUNCHER_CMD";
/// The default durable consumer name and core queue group — every launcher
/// instance joins the *same* ones, so each command is processed once.
pub const DEFAULT_GROUP: &str = "launcher-cmd";
/// The stream's duplicate window: above the publisher's retry horizon, per
/// ADR-0016 (the store stays the authority; `Nats-Msg-Id` is the bounded
/// transport shortcut).
pub const DUPLICATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(900);

/// The `create` command payload: the launch request, minus the run id —
/// the run id is the subject's (and, by the client convention, the
/// envelope id's), never the payload's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRunCommand {
    /// The harness catalog id, e.g. `claude-code` or `ours`.
    pub harness: String,
    /// The task the harness runs.
    pub prompt: String,
    /// The launch profile to use; defaults to the harness id.
    #[serde(default)]
    pub profile: Option<String>,
    /// The workspace hand-off of ADR-0026 §3: a seeded snapshot in, a
    /// collected change-set out. Absent, an ordinary launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<crate::launch::WorkspaceSpec>,
    /// The Job the run belongs to (ADR-0017): the workflow references of an
    /// agent step. All three are required together; absent, an ordinary
    /// launch. Coordinates only — the launcher holds no orchestration logic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<Uuid>,
    /// The workflow execution the run belongs to (ADR-0017); required
    /// together with `job_id` and `step_execution_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_execution_id: Option<Uuid>,
    /// The agent step's execution id (ADR-0017); required together with
    /// `job_id` and `workflow_execution_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_execution_id: Option<Uuid>,
    /// The human the run is initiated for: stored on the run row and
    /// exposed as the resource's `members` by the resolver, so the read
    /// actions admit them beside the owner. Anti-spoof: a non-null value
    /// is accepted only from a machine publisher or when it is the
    /// publisher's own id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_id: Option<Uuid>,
}

/// The `stop` command payload: empty — the subject names the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopRunCommand {}

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes. The
/// actions, kinds and `who` deliberately repeat the HTTP routes': one
/// vocabulary, one baseline, both faces.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    vec![
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "create".to_string(),
            action: "launcher.agents.create".to_string(),
            resource_kind: "LauncherRun".to_string(),
            // any verified publisher may create — exactly the HTTP route's
            // "signed in"; the publisher owns the run it creates
            who: CommandWho::default(),
        },
        CommandContract {
            domain: DOMAIN.to_string(),
            version: Version::V0,
            kind: KIND.to_string(),
            connector: None,
            verb: "stop".to_string(),
            action: "launcher.agents.stop".to_string(),
            resource_kind: "LauncherRun".to_string(),
            who: CommandWho {
                roles: vec!["org-admin".to_string()],
                owner: true,
                ..CommandWho::default()
            },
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

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema — the messaging
/// face's `openapi.json`, committed at `contracts/commands.json`.
#[must_use]
pub fn contract_document() -> serde_json::Value {
    let schemas: [(&str, schemars::Schema); 2] = [
        ("create", schemars::schema_for!(CreateRunCommand)),
        ("stop", schemars::schema_for!(StopRunCommand)),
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
        "service": "launcher",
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
            "subject_pattern": "launcher.v0.run.<run_id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id and whose payload is the recorded command reply. Deliberately neither an _INBOX (the JetStream publish acknowledgement would race it on stream-captured subjects) nor a lifecycle subject (those carry effects, Executed only): a client subscribes here before publishing and matches its own command id. Best-effort: the store stays the authority, and redelivering the same envelope republishes the recorded reply.",
        },
        "commands": commands,
    })
}

/// Where the committed contract document lives, relative to the workspace
/// root.
pub const CONTRACTS_PATH: &str = "contracts/commands.json";

/// The correlated reply subject of one run's commands:
/// `launcher.v0.run.<run_id>.evt.reply`. See the contract document for why
/// a dedicated subject (neither `_INBOX` nor a lifecycle subject).
///
/// # Errors
///
/// Returns an error when the run id does not form a valid subject segment.
pub fn reply_subject(run_id: Uuid) -> SharedResult<Subject> {
    Subject::new(DOMAIN, Version::V0, format!("run.{run_id}.evt.reply"))
}

/// The stateless publisher of the correlated reply channel. Replies are
/// published ONLY by `StoreIdempotency::publish_recorded`, after
/// `CommandGuard` has durably recorded the journal outcome (or read an
/// already-durable replay) and resolved the target `run_id` from the
/// committed journal row — never by the handler before the journal write,
/// and with no in-memory binding map to leak or share. Best-effort: the
/// store stays the authority, so a redelivery republishes a lost reply. The
/// proof is never part of a reply event.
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

    /// Publishes one durably recorded reply on `run_id`'s reply subject,
    /// correlated by `command_id`. Failures are logged and dropped — a
    /// redelivery of the envelope replays the reply from the journal.
    pub async fn publish_recorded(
        &self,
        run_id: Uuid,
        command_id: Uuid,
        reply: &serde_json::Value,
    ) {
        let Ok(subject) = reply_subject(run_id) else {
            return;
        };
        let mut envelope = EventEnvelope::new(self.source.clone(), reply.clone());
        envelope = envelope.with_correlation_id(command_id);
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
/// presenting the publisher's proof as the read credential (the deployment
/// gives the launcher no credential of its own — the documented fallback
/// of the port; a broken chain the parties-only gate refuses surfaces as a
/// fail-closed source error).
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
    /// The audit sink (the same domain outbox sink the HTTP guard uses).
    sink: std::sync::Arc<dyn AuditSink>,
    /// The guarding service name.
    service: String,
}

impl CommandAuditBridge {
    /// Wraps the audit sink.
    #[must_use]
    pub fn new(sink: std::sync::Arc<dyn AuditSink>, service: impl Into<String>) -> Self {
        CommandAuditBridge {
            sink,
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
            self.sink.audit(&audit).await
        })
    }
}

/// The guard's idempotence port over the R3A store: an envelope-level view
/// of the very table `launch`/`stop` arbitrate on. `begin` is read-only
/// (the atomic reservation stays in the operation layer, so there is
/// exactly one executor); `complete` records the exact reply for verbatim
/// replay — bookkeeping on the row the operation already completed. A
/// guard-level replay republishes the recorded reply on the correlated
/// reply channel — the handler does not run on this path, and a client
/// waiting on the channel must still get its answer.
pub struct StoreIdempotency {
    /// The R3A store.
    store: Store,
    /// The correlated reply channel.
    replies: ReplyPublisher,
}

impl StoreIdempotency {
    /// Wraps the store and the reply channel.
    #[must_use]
    pub fn new(store: Store, replies: ReplyPublisher) -> Self {
        StoreIdempotency { store, replies }
    }
}

impl IdempotencyStore for StoreIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> command::BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.envelope_begin(command_id).await? {
                EnvelopeBegin::Fresh => Ok(CommandBegin::Fresh),
                EnvelopeBegin::Replay { reply, .. } => {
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

    fn publish_recorded<'a>(
        &'a self,
        command_id: Uuid,
        subject: &'a Subject,
        outcome: &'a [u8],
    ) -> command::BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let reply: serde_json::Value = serde_json::from_slice(outcome)
                .map_err(|e| format!("the recorded reply of {command_id} does not parse: {e}"))?;
            // The committed journal row is authoritative (`stop` takes a free
            // command id); a pre-journal refusal falls back to the verified
            // command subject's run id — no in-memory binding map exists.
            let journaled = self.store.envelope_run_id(command_id).await?;
            let run_id = match journaled {
                Some(run_id) => Some(run_id),
                None => command::parse_command_subject(subject)
                    .and_then(|parts| Uuid::parse_str(&parts.resource_id).ok()),
            };
            let Some(run_id) = run_id else {
                tracing::warn!(
                    %command_id,
                    "neither the journal nor the command subject named a run for the recorded reply"
                );
                return Ok(());
            };
            self.replies
                .publish_recorded(run_id, command_id, &reply)
                .await;
            Ok(())
        })
    }
}

/// The production owner resolver: the run's owner from the run store,
/// fresh at decision time — the same source the HTTP guard's ownership
/// checks use, never the payload.
pub struct RunOwners {
    /// The run store.
    store: Store,
}

impl RunOwners {
    /// Wraps the store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        RunOwners { store }
    }
}

impl OwnerResolver for RunOwners {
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

/// The command handler: one dispatch per verb onto
/// [`crate::launch::Launcher`], with the verified principal as the run's
/// owner and the subject's resource id as the only run id. Lifecycle
/// events fire inside the pipeline on real effects only.
pub struct CommandHandler {
    /// The launcher pipeline (shared with the HTTP face).
    launcher: Launcher,
    /// The launcher's own service credential, driving the pipeline's
    /// delegation mint and sandbox leg for NATS-face launches (the
    /// publisher's credential never crosses the bus — see the module
    /// documentation).
    service_token: Option<String>,
    /// The optional application run port: when set by a hosting control
    /// plane, verified commands drive the application's durable launch
    /// process with the subject's deterministic run id.
    port: Option<Arc<dyn RunCommandPort>>,
}

impl CommandHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(launcher: Launcher, service_token: Option<String>) -> Self {
        CommandHandler {
            launcher,
            service_token,
            port: None,
        }
    }

    /// Routes verified create/stop commands through the application's run
    /// command port while keeping this guard, journal and reply contract.
    #[must_use]
    pub fn with_port(mut self, port: Arc<dyn RunCommandPort>) -> Self {
        self.port = Some(port);
        self
    }

    /// Handles one verified command by dispatching it. Once the guard
    /// records the outcome in the journal, `StoreIdempotency::publish_recorded`
    /// publishes the reply — ok and honest error alike — on
    /// `launcher.v0.run.<id>.evt.reply` resolved from that committed row, so
    /// a client waiting on the channel always gets its answer. (Guard-level
    /// denials never reach the handler: they are audited, and the client's
    /// bounded wait times out honestly.)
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
        let run_id: Uuid = request.resource_id.parse().map_err(|_| {
            format!(
                "the subject's resource id `{}` is not a uuid",
                request.resource_id
            )
        })?;
        let command_id = request.command_id;
        let outcome = self
            .dispatch(
                &parts.verb,
                run_id,
                command_id,
                request.envelope.payload,
                &request.principal,
            )
            .await;
        outcome.map_err(Into::into)
    }

    /// The per-verb dispatch onto the launcher. The reply value is the run
    /// record, so the store's reconstruction fallback (the crash window)
    /// answers exactly what a fresh execution answered.
    async fn dispatch(
        &self,
        verb: &str,
        run_id: Uuid,
        command_id: Uuid,
        payload: serde_json::Value,
        principal: &aioverload_events::command::EffectivePrincipal,
    ) -> Result<serde_json::Value, String> {
        let malformed = |verb: &str, e: serde_json::Error| {
            format!("the `{verb}` command payload does not match its contract: {e}")
        };
        match verb {
            "create" => {
                let command: CreateRunCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("create", e))?;
                // anti-spoof: a non-null initiator is accepted only from a
                // machine publisher (the owning services, bounded by proofs
                // and exact ACLs) or when it is the publisher's own id —
                // anything else is a deterministic refusal before any effect
                if let Some(initiator) = command.initiator_id
                    && initiator != principal.id
                    && principal.kind != aioverload_events::command::PublisherKind::Machine
                {
                    return Err(
                        "the initiator_id must be the publisher's own id (only a machine publisher may name another)"
                            .to_string(),
                    );
                }
                // the pipeline needs a credential for the delegation mint
                // and the sandbox leg: the launcher's own service token —
                // the publisher's credential never crosses the bus
                let Some(service_token) = self.service_token.clone() else {
                    return Err(
                        "the launcher has no service credential (sandbox.service_token) to drive \
                         NATS-face launches"
                            .to_string(),
                    );
                };
                let request = crate::launch::LaunchRequest {
                    harness: command.harness,
                    prompt: command.prompt,
                    profile: command.profile,
                    run_id: Some(run_id),
                    deployment: None,
                    workspace: command.workspace,
                    job_id: command.job_id,
                    workflow_execution_id: command.workflow_execution_id,
                    step_execution_id: command.step_execution_id,
                };
                let outcome = match &self.port {
                    Some(port) => port
                        .create(None, principal.id, command.initiator_id, &request)
                        .await
                        .map_err(|e| e.to_string())?,
                    None => self
                        .launcher
                        .launch(&service_token, principal.id, &request, command.initiator_id)
                        .await
                        .map_err(command_error)?,
                };
                let replayed = !outcome.was_executed();
                let mut value = serde_json::to_value(outcome.into_inner())
                    .map_err(|e| format!("the run record does not serialize: {e}"))?;
                // Preserve the journal's Fresh/Replayed arbitration for the
                // split API's 201-vs-200 mapping without persisting a token.
                value["replayed"] = serde_json::json!(replayed);
                Ok(value)
            }
            "stop" => {
                let _command: StopRunCommand =
                    serde_json::from_value(payload).map_err(|e| malformed("stop", e))?;
                let outcome = match &self.port {
                    Some(port) => port
                        .stop(None, principal.id, run_id, Some(command_id))
                        .await
                        .map_err(|e| e.to_string())?,
                    None => self
                        .launcher
                        .stop(run_id, Some(command_id), None)
                        .await
                        .map_err(command_error)?,
                };
                let replayed = !outcome.was_executed();
                let mut value = serde_json::to_value(outcome.into_inner())
                    .map_err(|e| format!("the run record does not serialize: {e}"))?;
                value["replayed"] = serde_json::json!(replayed);
                Ok(value)
            }
            other => Err(format!("no handler for the `{other}` command")),
        }
    }
}

/// Maps the operation error onto the reply's error string.
fn command_error(error: CommandError) -> String {
    error.to_string()
}

/// The split-`api` [`RunCommandPort`]: hands run create/stop off to the
/// worker over the existing guarded, journaled JetStream command face,
/// awaiting durable acceptance and the correlated reply on
/// `launcher.v0.run.<run_id>.evt.reply` — never an in-memory channel.
/// A human caller's bearer stays in this process: it is used only to mint
/// IAM's short-lived, subject+payload-bound proof, so the worker verifies
/// the human principal (and loads their roles fresh from IAM at decision
/// time through `HumanRoleSource`, never from the proof), never a payload id.
pub struct JetStreamRunCommands {
    bus: EventBus,
    minter: Arc<dyn aioverload_events::command::ProofMinter>,
    iam_url: String,
    source: String,
    bound: std::time::Duration,
}

impl JetStreamRunCommands {
    /// Wraps the bus, the service proof minter (for internal machine calls),
    /// the IAM URL used to mint per-call human proofs, and the reply bound.
    #[must_use]
    pub fn new(
        bus: EventBus,
        minter: Arc<dyn aioverload_events::command::ProofMinter>,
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

    async fn call(
        &self,
        run_id: Uuid,
        command_id: Uuid,
        verb: &str,
        payload: serde_json::Value,
        caller_id: Uuid,
        caller_token: Option<&str>,
    ) -> Result<crate::launch::OpOutcome<crate::state::RunRecord>, CommandError> {
        let subject = command::command_subject(DOMAIN, VERSION, KIND, run_id.to_string(), verb)
            .map_err(|e| CommandError::Invalid(e.to_string()))?;
        let reply = reply_subject(run_id).map_err(|e| CommandError::Failed(e.to_string()))?;
        let mut envelope = EventEnvelope::new(self.source.clone(), payload);
        envelope.id = command_id;
        envelope.correlation_id = Some(caller_id);
        envelope.causation_id = Some(caller_id);
        let caller_minter;
        let minter = match caller_token {
            Some(token) => {
                caller_minter = crate::harnesses::nats::IamProofMinter::new(&self.iam_url, token)
                    .map_err(|e| CommandError::Invalid(e.to_string()))?;
                &caller_minter as &dyn aioverload_events::command::ProofMinter
            }
            None => self.minter.as_ref(),
        };
        let mut value: serde_json::Value = self
            .bus
            .publish_command_await_reply(&subject, &reply, &envelope, minter, self.bound)
            .await
            .map_err(|e| classify_launch_error(&e.to_string()))?;
        // A completed journal row whose reply was not yet recorded (the crash
        // window) omits `replayed`: it already ran, so it replays as 200.
        let replayed = value
            .as_object_mut()
            .and_then(|map| map.remove("replayed"))
            .and_then(|flag| flag.as_bool())
            .unwrap_or(true);
        let run = serde_json::from_value(value)
            .map_err(|e| CommandError::Failed(format!("the run reply does not parse: {e}")))?;
        Ok(if replayed {
            crate::launch::OpOutcome::Replayed(run)
        } else {
            crate::launch::OpOutcome::Executed(run)
        })
    }
}

fn classify_launch_error(message: &str) -> CommandError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("already exists") || lower.contains("in flight") || lower.contains("conflict")
    {
        CommandError::Conflict(message.to_string())
    } else if lower.contains("no such run") || lower.contains("not found") {
        CommandError::NotFound(message.to_string())
    } else if lower.contains("does not match")
        || lower.contains("must be")
        || lower.contains("no handler")
    {
        CommandError::Invalid(message.to_string())
    } else {
        CommandError::Failed(message.to_string())
    }
}

impl RunCommandPort for JetStreamRunCommands {
    fn create<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller_id: Uuid,
        initiator_id: Option<Uuid>,
        request: &'a crate::launch::LaunchRequest,
    ) -> crate::launch::BoxFuture<
        'a,
        Result<crate::launch::OpOutcome<crate::state::RunRecord>, CommandError>,
    > {
        Box::pin(async move {
            if request.deployment.is_some() {
                return Err(CommandError::Invalid(
                    "AgentDeployment launches carry bridge secrets and are not supported on the NATS command face"
                        .to_string(),
                ));
            }
            let run_id = request.run_id.unwrap_or_else(Uuid::now_v7);
            let payload = serde_json::to_value(CreateRunCommand {
                harness: request.harness.clone(),
                prompt: request.prompt.clone(),
                profile: request.profile.clone(),
                workspace: request.workspace.clone(),
                job_id: request.job_id,
                workflow_execution_id: request.workflow_execution_id,
                step_execution_id: request.step_execution_id,
                initiator_id,
            })
            .map_err(|e| CommandError::Invalid(e.to_string()))?;
            // A fresh envelope id per call: LAUNCHER_CMD deduplicates
            // Nats-Msg-Id for 900s at the broker, which would drop an HTTP
            // replay before the worker sees it. `run_id` in the subject is
            // the idempotency key the worker's DBOS process and launch
            // journal resolve.
            self.call(
                run_id,
                Uuid::now_v7(),
                "create",
                payload,
                caller_id,
                caller_token,
            )
            .await
        })
    }

    fn stop<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller_id: Uuid,
        run_id: Uuid,
        command_id: Option<Uuid>,
    ) -> crate::launch::BoxFuture<
        'a,
        Result<crate::launch::OpOutcome<crate::state::RunRecord>, CommandError>,
    > {
        Box::pin(async move {
            let command_id = command_id.unwrap_or_else(Uuid::now_v7);
            let payload = serde_json::to_value(StopRunCommand {})
                .map_err(|e| CommandError::Invalid(e.to_string()))?;
            self.call(run_id, command_id, "stop", payload, caller_id, caller_token)
                .await
        })
    }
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

/// Assembles the production guard over the real iam ports and the R3A
/// store — the one composition both the daemon and the tests use.
#[must_use]
pub fn assemble_guard(
    verifier: TokenVerifier,
    delegations: IamDelegationSource,
    authorizer: Arc<Authorizer>,
    audit: Arc<dyn AuditSink>,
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
        Arc::new(StoreIdempotency::new(store.clone(), replies)),
        service,
    )
    .with_owners(Some(Arc::new(RunOwners::new(store))))
    .with_human_roles(human_roles)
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
/// owner resolver, the authorizer, the audit sink or the idempotence
/// store could not answer, so the decision could not be made and the
/// handler never ran. A **handler (ops) error is a final reply and is
/// ACKed**: the outcome is recorded — an ops-transient failure as
/// `failed_transient`, which the store retries on the honest
/// republication of the same envelope (a fresh proof over the same
/// bytes; the store takes the row over), a terminal failure as a replay
/// that answers the same error forever. Nothing is ever silently
/// re-executed.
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

    /// The registry resolves both verbs and denies the rest — and the
    /// actions repeat the HTTP vocabulary, so the committed Cedar baseline
    /// governs both faces.
    #[test]
    fn the_registry_covers_the_two_verbs() -> SharedResult<()> {
        let registry = registry()?;
        let id = Uuid::now_v7();
        for verb in ["create", "stop"] {
            let subject =
                command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), verb)?;
            let resolved = registry
                .resolve(&subject)
                .unwrap_or_else(|| panic!("`{verb}` resolves"));
            assert_eq!(resolved.resource_id, id.to_string());
            assert!(
                resolved.contract.action.starts_with("launcher.agents."),
                "the action repeats the HTTP vocabulary: {}",
                resolved.contract.action
            );
            assert_eq!(resolved.contract.resource_kind, "LauncherRun");
        }
        let undeclared =
            command::command_subject(DOMAIN, Version::V0, KIND, id.to_string(), "steal")?;
        assert!(registry.resolve(&undeclared).is_none());
        Ok(())
    }

    /// The who matches the HTTP routes: create stays open to any verified
    /// publisher, stop is owner or org-admin.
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
