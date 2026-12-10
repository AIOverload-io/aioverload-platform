//! The NATS command face of the workitems service (ADR-0013, ADR-0025 §9,
//! ADR-0029 §8): the same operations as the HTTP face — item
//! create/get/edit/reparent/assign/decide/transition and project
//! create/get/edit/archive/restore plus membership and repository
//! references — as guarded, journaled, durable commands on
//! resource-scoped subjects, with correlated replies and the shared
//! command journal, plus the one NATS-only command: the external work-item
//! import (`import_external`, ADR-0035 R1 — the messaging face is for
//! commands, no HTTP route exists for it). The handlers are thin adapters
//! over [`crate::ops::Ops`].
//!
//! The two kinds ride ONE stream, ONE durable consumer and ONE reply
//! channel shape (`workitems.v0.<kind>.<id>.evt.reply`); the actions and
//! the `who` repeat the HTTP routes' own vocabulary — one Cedar baseline,
//! both faces. The read-only list and items operations stay HTTP-only
//! (ADR-0013: the messaging face is for commands). One deliberate
//! asymmetry, the proof format's own: proofs never carry roles, so the
//! org-admin arm — declared for vocabulary parity — stays inert on this
//! face; the owner arm (and the members arm, on `get` since M3 and on the
//! item read/assign/decide/transition since the Project v1 members
//! amendment) resolves fresh from the store. The org-admin-only ownership
//! transfer therefore refuses here, audited — it rides the HTTP face, and
//! an org-admin who is neither the item's reporter nor a project member is
//! denied here exactly like any outsider.
//!
//! The stream's subject filter extends additively from the item-only
//! `workitems.v0.item.*.cmd.>` to BOTH kinds (ADR-0029 §8, "a NATS stream
//! update at deploy"): [`ensure_stream`] creates the stream with the two
//! capture filters on a fresh server and UPDATES a pre-existing stream
//! whose filter still lacks the project arm — same for the durable
//! consumer's umbrella filter.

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
    AddProjectMemberRequest, AddProjectRepositoryRequest, AssignItemRequest, CreateItemRequest,
    CreateProjectRequest, DecideRequest, EditItemRequest, EditProjectRequest,
    ExternalWorkItemUpsert, ProjectMember, ProjectRepository, RemoveProjectMemberRequest,
    RemoveProjectRepositoryRequest, ReparentRequest, TransitionRequest,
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
/// The umbrella subject filter of the command face — the durable
/// consumer's filter, covering BOTH kinds' command subjects
/// (`workitems.v0.<kind>.<resource_id>.cmd.<verb>`, the workflows
/// `*.*.cmd.>` pattern).
pub const COMMAND_FILTER: &str = "workitems.v0.*.*.cmd.>";
/// The subjects the command stream captures (ADR-0029 §8): the item arm
/// and, since M3, the project arm — the additive extension of the M2
/// stream's single item filter ("a NATS stream update at deploy").
pub const COMMAND_STREAM_SUBJECTS: [&str; 2] =
    ["workitems.v0.item.*.cmd.>", "workitems.v0.project.*.cmd.>"];
/// The stream's duplicate window: the server minimum, far below any
/// retry interval — the journal stays the dedup authority.
pub const DUPLICATE_WINDOW: std::time::Duration = std::time::Duration::from_millis(100);
/// The service name traces, events and audit carry.
pub const SERVICE: &str = "workitems-service";

/// The declared command contracts — the data the registry resolves, the
/// policy generator consumes, and the committed document serializes. The
/// actions, kinds and `who` repeat the HTTP routes': one vocabulary, one
/// baseline, both faces. The project `get` carries the members arm (M3);
/// since the Project v1 members amendment (ADR-0029 §4, R0) the item
/// `get`/`assign`/`decide`/`transition` carry it too — the WorkItem
/// resolver now returns the filing project's members beside the reporter
/// (empty for a legacy unfiled item, so the arm can only deny there). The
/// item `edit`/`reparent` and the create stay memberless: members operate
/// filed items, they do not reshape them.
#[must_use]
pub fn contracts() -> Vec<CommandContract> {
    let contract = |kind: &str,
                    verb: &str,
                    action: &str,
                    resource_kind: &str,
                    roles: &[&str],
                    owner: bool,
                    members: bool| {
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
                members,
            },
        }
    };
    vec![
        contract(
            "item",
            "create",
            "workitems.items.create",
            "WorkItem",
            &[],
            false,
            false,
        ),
        // the item read admits the reporter, the filing project's members
        // and the org-admin — the admin arm is inert on this face (proofs
        // never carry roles), exactly the HTTP contract's vocabulary
        contract(
            "item",
            "get",
            "workitems.items.get",
            "WorkItem",
            &["org-admin"],
            true,
            true,
        ),
        contract(
            "item",
            "edit",
            "workitems.items.edit",
            "WorkItem",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "item",
            "reparent",
            "workitems.items.edit",
            "WorkItem",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "item",
            "assign",
            "workitems.items.assign",
            "WorkItem",
            &["org-admin"],
            true,
            true,
        ),
        contract(
            "item",
            "decide",
            "workitems.items.decide",
            "WorkItem",
            &["org-admin"],
            true,
            true,
        ),
        contract(
            "item",
            "transition",
            "workitems.items.transition",
            "WorkItem",
            &["org-admin"],
            true,
            true,
        ),
        // the external import (ADR-0035 §3): NATS-only, signed-in — the
        // machine-only rule is the audited ops predicate beside the
        // contract (a Cedar role arm could not fire on this face: proofs
        // never carry roles); the reporter is the verified proof subject,
        // never a payload field
        contract(
            "item",
            "import_external",
            "workitems.items.import_external",
            "WorkItem",
            &[],
            false,
            false,
        ),
        // the Project arm (ADR-0029 §8): the human-only create is the
        // ops predicate beside the signed-in contract, never a Cedar
        // arm; get carries owner ∨ members ∨ org-admin
        contract(
            "project",
            "create",
            "workitems.projects.create",
            "Project",
            &[],
            false,
            false,
        ),
        contract(
            "project",
            "get",
            "workitems.projects.get",
            "Project",
            &["org-admin"],
            true,
            true,
        ),
        contract(
            "project",
            "edit",
            "workitems.projects.edit",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "archive",
            "workitems.projects.archive",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "restore",
            "workitems.projects.restore",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "add_member",
            "workitems.projects.members_add",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "remove_member",
            "workitems.projects.members_remove",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "add_repository",
            "workitems.projects.repositories_add",
            "Project",
            &["org-admin"],
            true,
            false,
        ),
        contract(
            "project",
            "remove_repository",
            "workitems.projects.repositories_remove",
            "Project",
            &["org-admin"],
            true,
            false,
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

/// The `import_external` command contract mapped into iam's route-contract
/// shape — the explicit `policy_gen` input ADR-0035 §9 binds: the workitems
/// Cedar baseline is generated from `openapi::contracts()` +
/// `action::action_contracts()` (the composition in `guard.rs`'s drift
/// test), NEVER from the committed `commands.json` — a drift-gated
/// document, not a generator input. Without this mapping the import action
/// would be absent from the generated baseline and every import command
/// would deny. The shape is the action contract's own: method `NATS`, the
/// command filter as the path, the `WorkItem` subject literal, `SignedIn`,
/// the contract's `who`.
#[must_use]
pub fn import_policy_contract() -> aioverload_iam::guard::RouteContract {
    let contract = contracts()
        .into_iter()
        .find(|contract| contract.verb == "import_external")
        .expect("the import_external contract is declared");
    aioverload_iam::guard::RouteContract {
        method: "NATS".to_string(),
        path: contract
            .filter()
            .expect("the contract filter builds")
            .to_string(),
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
    }
}

/// The committed contract document: every command with its subject filter,
/// action, resource kind, `who` and payload JSON Schema.
#[must_use]
pub fn contract_document() -> Value {
    // the payload schemas, keyed by (kind, verb) — the two kinds share
    // the create/get/edit verbs with DIFFERENT payloads
    let schemas: [((&str, &str), schemars::Schema); 17] = [
        (("item", "create"), schemars::schema_for!(CreateItemRequest)),
        (("item", "get"), schemars::schema_for!(EmptyCommand)),
        (("item", "edit"), schemars::schema_for!(EditItemRequest)),
        (("item", "reparent"), schemars::schema_for!(ReparentRequest)),
        (("item", "assign"), schemars::schema_for!(AssignItemRequest)),
        (("item", "decide"), schemars::schema_for!(DecideRequest)),
        (
            ("item", "transition"),
            schemars::schema_for!(TransitionRequest),
        ),
        (
            ("item", "import_external"),
            schemars::schema_for!(ExternalWorkItemUpsert),
        ),
        (
            ("project", "create"),
            schemars::schema_for!(CreateProjectRequest),
        ),
        (("project", "get"), schemars::schema_for!(EmptyCommand)),
        (
            ("project", "edit"),
            schemars::schema_for!(EditProjectRequest),
        ),
        (("project", "archive"), schemars::schema_for!(EmptyCommand)),
        (("project", "restore"), schemars::schema_for!(EmptyCommand)),
        (
            ("project", "add_member"),
            schemars::schema_for!(AddProjectMemberRequest),
        ),
        (
            ("project", "remove_member"),
            schemars::schema_for!(RemoveProjectMemberRequest),
        ),
        (
            ("project", "add_repository"),
            schemars::schema_for!(AddProjectRepositoryRequest),
        ),
        (
            ("project", "remove_repository"),
            schemars::schema_for!(RemoveProjectRepositoryRequest),
        ),
    ];
    let commands: Vec<Value> = contracts()
        .iter()
        .map(|contract| {
            let schema = schemas
                .iter()
                .find(|((kind, verb), _)| *kind == contract.kind && *verb == contract.verb)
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
            "subjects": COMMAND_STREAM_SUBJECTS,
            "duplicate_window_ms": DUPLICATE_WINDOW.as_millis(),
        },
        "reply_channel": {
            "subject_pattern": "workitems.v0.<kind>.<id>.evt.reply",
            "description": "The correlated reply of every processed command (ok, replayed or honestly failed), as an envelope whose correlation_id is the command id — `workitems.v0.item.<id>.evt.reply` and `workitems.v0.project.<id>.evt.reply`. Best-effort: the journal stays the authority.",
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

/// The correlated reply subject of one resource's commands:
/// `workitems.v0.<kind>.<id>.evt.reply` — `item.<id>` and `project.<id>`
/// (ADR-0029 §8).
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
/// The WorkItem arm returns the reporter as the owner and, since the
/// Project v1 members amendment (R0), the filing project's members beside
/// it — the item contracts (`get`/`assign`/`decide`/`transition`) declare
/// `who.members`, so the generated schema declares the attribute and the
/// non-empty set is Cedar-conformant. A legacy unfiled item resolves an
/// EMPTY member set: the arm can only deny there, and the unfiled
/// behavior is exactly the pre-amendment one (reporter and org-admin
/// only). The Project arm stays owner + members as M3 shipped it.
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

    /// The WorkItem authorization facts: the reporter (the owner arm) and,
    /// for a filed item, the filing project's members (the members arm) —
    /// the existing `members_for_project` read, empty for a legacy unfiled
    /// item. `None` when the item is unknown (the guard denies fail-closed).
    async fn item_attributes(&self, id: &str) -> SharedResult<Option<(Vec<Uuid>, Vec<Uuid>)>> {
        let Some(item) = self
            .store
            .item(
                Uuid::parse_str(id)
                    .map_err(|e| format!("the item id `{id}` is not a UUID: {e}"))?,
            )
            .await?
        else {
            return Ok(None);
        };
        let members = match item.project_id {
            Some(project_id) => self
                .store
                .members(project_id)
                .await?
                .into_iter()
                .map(|member| member.principal_id)
                .collect(),
            None => Vec::new(),
        };
        Ok(Some((vec![item.reporter_id], members)))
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
                // the item's owners are its reporter; the members are the
                // filing project's (empty for a legacy unfiled item)
                "WorkItem" => self.item_attributes(id).await?,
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
                // the item's owners are its reporter; the members are the
                // filing project's (empty for a legacy unfiled item)
                "WorkItem" => self.item_attributes(&id).await?,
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
        let reply_subject = reply_subject(&parts.kind, &request.resource_id)?;
        self.store
            .attach_outcome_subject(command_id, &reply_subject.to_string())
            .await?;
        let outcome = self
            .dispatch(
                &parts.kind,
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

    /// The per-kind, per-verb dispatch onto the operation layer.
    async fn dispatch(
        &self,
        kind: &str,
        verb: &str,
        resource_id: &str,
        payload: Value,
        principal: EffectivePrincipal,
    ) -> Result<Value, String> {
        match kind {
            "item" => {
                self.dispatch_item(verb, resource_id, payload, principal)
                    .await
            }
            "project" => {
                self.dispatch_project(verb, resource_id, payload, principal)
                    .await
            }
            _ => Err(format!("no contract declares `{kind}.{verb}`")),
        }
    }

    /// The item arm: one dispatch per verb onto [`crate::ops::Ops`].
    async fn dispatch_item(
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
                // the membership gate's admin arm narrows on the proof's
                // roles — proofs never carry roles, so it is honestly
                // false here (the edit_project precedent); the owner and
                // member arms decide, the predicate lives in the ops
                // layer, audited there
                let item = self
                    .ops
                    .create_item(
                        &command,
                        actor,
                        principal.roles.iter().any(|role| role == "org-admin"),
                    )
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
                // the filing's membership gate narrows on the proof's
                // roles — honestly false here, like the create above
                let item = self
                    .ops
                    .edit_item(
                        id,
                        &command,
                        actor,
                        principal.roles.iter().any(|role| role == "org-admin"),
                    )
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
                // the members-arm narrowing (cancel only) narrows on the
                // proof's roles — honestly false here (proofs never carry
                // roles), so a non-reporter caller is a member and may only
                // cancel; the ops layer's denial is audited
                let item = self
                    .ops
                    .transition_item(
                        id,
                        &command,
                        actor,
                        principal.roles.iter().any(|role| role == "org-admin"),
                    )
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(item).map_err(|e| e.to_string())
            }
            "import_external" => {
                let command: ExternalWorkItemUpsert =
                    serde_json::from_value(payload).map_err(|e| malformed("import_external", e))?;
                // the machine-only rule (ADR-0035 §3) is enforced in the
                // ops layer, shared with no other route and audited there;
                // the reporter is the authenticated proof subject — never
                // a payload field; the ops layer recomputes the
                // deterministic item id and requires it to equal the
                // subject's resource id
                let item = self
                    .ops
                    .import_external_item(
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
            _ => Err(format!("no contract declares `item.{verb}`")),
        }
    }

    /// The project arm (ADR-0029 §8): one dispatch per verb onto
    /// [`crate::ops::Ops`], with the same reply shapes as the HTTP face —
    /// the detail `{project, members, repositories}` for every mutation
    /// and the read, the bare project for the create. The org-admin-only
    /// ownership transfer refuses here — proofs never carry roles (the
    /// role arm is inert by proof design), so the ops layer's audited
    /// narrowing denies it; it rides the HTTP face.
    async fn dispatch_project(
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
            .map_err(|e| format!("the project id `{resource_id}` is not a UUID: {e}"))?;
        let actor = principal.id;
        let detail = |project: crate::contracts::Project,
                      members: Vec<ProjectMember>,
                      repositories: Vec<ProjectRepository>| {
            json!({ "project": project, "members": members, "repositories": repositories })
        };
        match verb {
            "create" => {
                let mut command: CreateProjectRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("create", e))?;
                command.id = Some(id);
                // the human-only rule (ADR-0029 §4) is enforced in the ops
                // layer, shared with the HTTP face and audited there
                let (project, _created) = self
                    .ops
                    .create_project(
                        &command,
                        actor,
                        principal_kind(principal.kind),
                        principal.on_behalf_of.is_some(),
                    )
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(project).map_err(|e| e.to_string())
            }
            "get" => {
                let (project, members, repositories) =
                    self.ops.get_project(id).await.map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "edit" => {
                let command: EditProjectRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("edit", e))?;
                // proofs never carry roles: the admin flag is honestly
                // false here, so an ownership transfer is refused, audited
                let (project, members, repositories) = self
                    .ops
                    .edit_project(
                        id,
                        &command,
                        actor,
                        principal.roles.iter().any(|role| role == "org-admin"),
                    )
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "archive" => {
                let (project, members, repositories) =
                    self.ops.archive_project(id).await.map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "restore" => {
                let (project, members, repositories) =
                    self.ops.restore_project(id).await.map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "add_member" => {
                let command: AddProjectMemberRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("add_member", e))?;
                let ((project, members, repositories), _created) = self
                    .ops
                    .add_project_member(id, &command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "remove_member" => {
                let command: RemoveProjectMemberRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("remove_member", e))?;
                let (project, members, repositories) = self
                    .ops
                    .remove_project_member(id, &command)
                    .await
                    .map_err(op_err)?
                    .0;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "add_repository" => {
                let command: AddProjectRepositoryRequest =
                    serde_json::from_value(payload).map_err(|e| malformed("add_repository", e))?;
                let ((project, members, repositories), _created) = self
                    .ops
                    .add_project_repository(id, &command, actor)
                    .await
                    .map_err(op_err)?;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            "remove_repository" => {
                let command: RemoveProjectRepositoryRequest = serde_json::from_value(payload)
                    .map_err(|e| malformed("remove_repository", e))?;
                let (project, members, repositories) = self
                    .ops
                    .remove_project_repository(id, &command)
                    .await
                    .map_err(op_err)?
                    .0;
                serde_json::to_value(detail(project, members, repositories))
                    .map_err(|e| e.to_string())
            }
            _ => Err(format!("no contract declares `project.{verb}`")),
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

/// The command stream, ensured (WorkQueue retention): created with BOTH
/// capture filters on a fresh server, and — because async-nats'
/// `get_or_create_stream` never updates an existing stream — explicitly
/// UPDATED when a pre-existing deployment still captures the M2 item-only
/// filter: the additive stream subject extension ADR-0029 §8 names ("a
/// NATS stream update at deploy"), applied at boot so a project command
/// can never publish into an uncaptured subject.
///
/// # Errors
///
/// Returns an error when the stream cannot be ensured or updated.
pub async fn ensure_stream(bus: &EventBus) -> SharedResult<aioverload_events::stream::Stream> {
    let subjects = COMMAND_STREAM_SUBJECTS
        .iter()
        .map(aioverload_events::subject::SubjectFilter::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("the command stream subjects: {e}"))?;
    let stream = bus
        .jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(DEFAULT_STREAM, subjects)
                .with_retention(aioverload_events::stream::Retention::WorkQueue)
                .with_duplicate_window(DUPLICATE_WINDOW),
        )
        .await?;
    // the deployed filter: a pre-M3 stream captures the item arm only —
    // extend it additively, rebuilding over the LIVE config so that ONLY
    // the subjects change: an out-of-band tuned setting (the operator's
    // own `nats stream update`) survives the deploy-time extension instead
    // of being reset to the library defaults (the M3 NIT; the durable twin
    // below keeps the same discipline)
    let info = stream.info().await?;
    let mut live: Vec<String> = info.config.subjects.clone();
    live.sort();
    let mut desired: Vec<String> = COMMAND_STREAM_SUBJECTS
        .iter()
        .map(|subject| subject.to_string())
        .collect();
    desired.sort();
    if live != desired {
        let raw = async_nats::jetstream::new(bus.client().clone());
        let mut config = info.config;
        config.subjects = desired.clone();
        raw.update_stream(config)
            .await
            .map_err(|e| format!("failed to extend the `{DEFAULT_STREAM}` subjects: {e}"))?;
        tracing::info!(
            stream = DEFAULT_STREAM,
            subjects = ?desired,
            "the command stream subjects were extended additively (ADR-0029 §8)"
        );
    }
    Ok(stream)
}

/// The durable consumer's umbrella filter, ensured: a fresh consumer is
/// created with it, and a pre-M3 consumer — whose filter still names the
/// item arm only — is UPDATED to it at boot, the same additive discipline
/// as [`ensure_stream`]; without the update the shared durable would
/// never see a project command.
///
/// # Errors
///
/// Returns an error when the consumer's filter cannot be ensured.
async fn ensure_durable_filter(bus: &EventBus) -> SharedResult<()> {
    let raw = async_nats::jetstream::new(bus.client().clone());
    let stream = raw
        .get_stream(DEFAULT_STREAM)
        .await
        .map_err(|e| format!("failed to read the `{DEFAULT_STREAM}` stream: {e}"))?;
    let info = stream
        .consumer_info(DEFAULT_DURABLE)
        .await
        .map_err(|e| format!("failed to read the `{DEFAULT_DURABLE}` consumer: {e}"))?;
    if info.config.filter_subject == COMMAND_FILTER {
        return Ok(());
    }
    let mut config = info.config;
    config.filter_subject = COMMAND_FILTER.to_string();
    config.filter_subjects.clear();
    stream
        .update_consumer(config)
        .await
        .map_err(|e| format!("failed to widen the `{DEFAULT_DURABLE}` filter: {e}"))?;
    tracing::info!(
        stream = DEFAULT_STREAM,
        durable = DEFAULT_DURABLE,
        filter = COMMAND_FILTER,
        "the durable consumer filter was widened to both command kinds (ADR-0029 §8)"
    );
    Ok(())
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
    // the consumer now exists: align a pre-M3 durable's filter with the
    // umbrella (a fresh one is born with it)
    ensure_durable_filter(&bus).await?;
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

/// The command subject of one project verb (ADR-0029 §8):
/// `workitems.v0.project.<id>.cmd.<verb>`.
///
/// # Errors
///
/// Returns an error when the parts do not form a valid subject.
pub fn project_command_subject(id: Uuid, verb: &str) -> SharedResult<Subject> {
    command_subject(DOMAIN, Version::V0, "project", id.to_string(), verb)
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
