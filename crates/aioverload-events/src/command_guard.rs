//! The consumer-side command guard: every command becomes a verified,
//! authorized, audited, idempotent decision — or a denial (ADR-0016).
//!
//! [`CommandGuard`] is the messaging twin of the HTTP guard. Where the HTTP
//! guard turns a request into a Cedar decision, the command guard turns a
//! received message into one, in this order — every failure fails closed:
//!
//! 1. the subject and the envelope parse (an unparsable command is denied,
//!    never executed);
//! 2. the [`PROOF_HEADER`] proof verifies
//!    through the [`ProofVerifier`] port (IAM's public-key verifier in
//!    production): the `aud` claim must equal the subject the message
//!    arrived on, the `payload_hash` claim must equal the sha256 of the
//!    received bytes, and the proof must be unexpired — an ordinary token
//!    without these bindings is not a command proof and is denied;
//! 3. the best-effort jti replay cache short-circuits a proof this instance
//!    already completed (it replays the recorded outcome; it is never the
//!    authority — see step 7);
//! 4. the subject resolves against the declared
//!    [`CommandRegistry`] — a command with
//!    no contract is denied before anything runs;
//! 5. an agent's ADR-0012 delegation chain verifies through the
//!    [`DelegationSource`] port: the delegation exists, is unrevoked and
//!    unexpired, agent and delegator match the proof, and the proof's scopes
//!    are a subset of the delegation's. A chain-valid agent then evaluates
//!    **on behalf of its delegator** — roles stripped (roles are never
//!    delegated), the delegation's fresh scopes on the principal — exactly
//!    the platform's reference pattern. A direct **human** publisher's roles
//!    are loaded fresh through the [`HumanRoleSource`] port (when
//!    registered) with the proof as the self-read credential — never from
//!    the proof or payload;
//! 6. owner-gated contracts (`who.owner`) resolve the resource's owners
//!    fresh at decision time through the [`OwnerResolver`] port — the
//!    owning service's own data, never client input. An unknown resource
//!    denies uniformly; a failing resolver fails closed; with no resolver
//!    registered the attributes stay absent, so the owner arm of the Cedar
//!    policy cannot fire (fail closed) while a declared org-admin arm stays
//!    independent of the resolver;
//! 7. the Cedar decision over the command contract runs through the
//!    [`CommandAuthorizer`] port, and the allow is audited through the
//!    [`CommandAuditSink`] port — an allow that cannot be audited is
//!    withdrawn and the handler never runs;
//! 8. the service's [`IdempotencyStore`] decides: a completed command
//!    replays its recorded outcome, a reserved one is retried later, and
//!    only a `Fresh` reservation runs the handler — the decision to execute
//!    is atomic with the outcome record at the service, which is the only
//!    authority (the jti cache above and the transport's `Nats-Msg-Id` are
//!    bounded shortcuts, never the mechanism);
//! 9. the handler runs with the *verified* principal — never a payload
//!    identity — and the outcome is recorded in the service's idempotence
//!    store first, then published via `IdempotencyStore::publish_recorded`
//!    (so a reply can never escape before its journal row is durable). A
//!    handler that returns [`TransientCommandError`] (an unavailable
//!    dependency such as the workflow engine) records **no** final outcome:
//!    the reservation stays reclaimable and the durable delivery is NAK'd
//!    so the same deterministic command id can heal once the dependency
//!    recovers.
//!
//! # Serving: one queue group, two transports
//!
//! [`CommandGuard::serve`] consumes core NATS through a **queue group**:
//! every instance of the owning service joins the *same* group on the
//! command filter, so the server delivers each command to exactly one
//! instance. A second, distinct group would process every command twice —
//! queue groups are for commands, duplicate groups are for events. Responses
//! travel on the request's `_INBOX` reply subject (see the
//! [`command`](crate::command) module documentation: an unguessable
//! capability, not a confidentiality boundary).
//!
//! [`CommandGuard::serve_stream`] consumes a JetStream durable pull consumer
//! on a **WorkQueue**-retention command stream — again one durable name
//! shared by every instance. A final outcome (executed, replayed, denied)
//! acknowledges the message; a transient failure (a source the decision
//! needed could not answer, an allow that could not be audited, a store that
//! could not record) negatively acknowledges it for redelivery after the
//! guard's nak delay. Facts and lifecycle events stay on Limits-retention
//! streams — commands never share their streams (see
//! [`crate::command`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aioverload_shared::tracing;
use async_nats::HeaderMap;
use futures::StreamExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::SharedResult;
use crate::bus::EventBus;
use crate::command::{
    CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorizer, CommandBegin,
    CommandDecision, CommandRegistry, DelegationSource, EffectivePrincipal, HumanRoleSource,
    IdempotencyStore, OwnerResolver, PROOF_HEADER, ProofVerifier, PublisherClaims, payload_hash,
};
use crate::events::EventEnvelope;
use crate::stream::Consumer;
use crate::subject::{Subject, SubjectFilter};

/// The default lifetime of a jti cache entry: the proof TTL. Beyond it the
/// proof itself is dead, so the entry can never match again.
const DEFAULT_JTI_TTL: Duration = Duration::from_secs(60);

/// The default redelivery delay for a transiently failed durable command.
const DEFAULT_NAK_DELAY: Duration = Duration::from_secs(5);

/// The cap on jti cache entries; beyond it new entries are simply not
/// cached — the cache is best-effort by contract.
const JTI_CACHE_CAP: usize = 10_000;

/// A command handed to the handler: everything the guard verified, nothing
/// it did not.
#[derive(Debug)]
pub struct CommandRequest<T> {
    /// The command envelope id — the idempotence and correlation key.
    pub command_id: Uuid,
    /// The concrete subject the command arrived on.
    pub subject: Subject,
    /// The resource id from the subject (the decision's resource, never a
    /// payload value).
    pub resource_id: String,
    /// The command envelope with its typed payload.
    pub envelope: EventEnvelope<T>,
    /// The verified effective principal (the delegator for a chain-verified
    /// agent, with roles stripped and the delegation's scopes).
    pub principal: EffectivePrincipal,
}

/// The consumer-side command guard; see the [module documentation](self)
/// for the pipeline and the serving topology.
///
/// The guard is transport-facing and storage-free: identity, authorization,
/// audit and idempotence plug in through the ports of [`crate::command`], so
/// the owning service composes its own IAM wiring and its own store.
pub struct CommandGuard {
    /// The declared command contracts.
    registry: CommandRegistry,
    /// The proof verifier (IAM's public-key verifier in production).
    verifier: Arc<dyn ProofVerifier>,
    /// The delegation loader for the chain verification.
    delegations: Arc<dyn DelegationSource>,
    /// The Cedar decision engine.
    authorizer: Arc<dyn CommandAuthorizer>,
    /// The audit sink.
    audit: Arc<dyn CommandAuditSink>,
    /// The idempotence store of the owning service — the only authority on
    /// whether a command executes.
    store: Arc<dyn IdempotencyStore>,
    /// The owner resolver of the owning service, when this composition
    /// guards owner contracts. `None` leaves the owner arm of every
    /// `who.owner` contract unable to fire — fail closed (ADR-0012).
    owners: Option<Arc<dyn OwnerResolver>>,
    /// Fresh role loader for direct human publishers, when this composition
    /// serves human role-gated commands. `None` leaves every command
    /// publisher role-free, exactly as before.
    human_roles: Option<Arc<dyn HumanRoleSource>>,
    /// The service name audit events are attributed to.
    service: String,
    /// The best-effort replay cache: proof jti → the recorded outcome bytes
    /// and when they were cached. Only ever a shortcut — the store decides.
    jti: Mutex<HashMap<Uuid, (Vec<u8>, Instant)>>,
    /// How long a jti entry lives (the proof TTL).
    jti_ttl: Duration,
    /// The redelivery delay for a transiently failed durable command.
    nak_delay: Duration,
}

/// What one processed command leaves behind: the reply bytes, and whether
/// the outcome is final or transiently failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandFlow {
    /// Executed, replayed or denied for good: reply (core), ack (stream) or
    /// return directly (in-process adapter).
    Final(Vec<u8>),
    /// A source the decision or handler needed failed: reply with the error
    /// (core), nak for redelivery (stream) or surface a transient error
    /// (in-process adapter). No final outcome was recorded.
    Transient(Vec<u8>),
}

impl CommandFlow {
    /// Whether this outcome is final (`true`) or transient (`false`).
    #[must_use]
    pub fn is_final(&self) -> bool {
        matches!(self, Self::Final(_))
    }

    /// Consumes the flow into its correlated reply bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Final(bytes) | Self::Transient(bytes) => bytes,
        }
    }
}

/// A transient dependency failure returned by a command handler (for
/// example an unavailable workflow engine on start/cancel/signal or an
/// approval delivery): the guard records **no** final outcome, so the
/// reservation can be reclaimed and the command redelivered once the
/// dependency recovers. Final domain refusals (`BadRequest`, `Conflict`,
/// `NotFound`, anti-spoof) must return their ordinary error instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransientCommandError(pub String);

impl std::fmt::Display for TransientCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransientCommandError {}

impl CommandGuard {
    /// Assembles the guard over its ports; `service` names the guarding
    /// service in audit events.
    #[must_use]
    pub fn new(
        registry: CommandRegistry,
        verifier: Arc<dyn ProofVerifier>,
        delegations: Arc<dyn DelegationSource>,
        authorizer: Arc<dyn CommandAuthorizer>,
        audit: Arc<dyn CommandAuditSink>,
        store: Arc<dyn IdempotencyStore>,
        service: impl Into<String>,
    ) -> Self {
        CommandGuard {
            registry,
            verifier,
            delegations,
            authorizer,
            audit,
            store,
            owners: None,
            human_roles: None,
            service: service.into(),
            jti: Mutex::new(HashMap::new()),
            jti_ttl: DEFAULT_JTI_TTL,
            nak_delay: DEFAULT_NAK_DELAY,
        }
    }

    /// Registers the owner resolver of the owning service — the composition
    /// step `who.owner` contracts need (ADR-0012). Without it the owner arm
    /// of every owner contract stays unable to fire: fail closed.
    #[must_use]
    pub fn with_owners(mut self, owners: Option<Arc<dyn OwnerResolver>>) -> Self {
        self.owners = owners;
        self
    }

    /// Registers the fresh role source for direct human publishers
    /// (ADR-0016: roles never ride the proof; machines and delegated agents
    /// never call it).
    #[must_use]
    pub fn with_human_roles(mut self, human_roles: Option<Arc<dyn HumanRoleSource>>) -> Self {
        self.human_roles = human_roles;
        self
    }

    /// Overrides the jti cache entry lifetime (default: 60 s, the proof
    /// TTL).
    #[must_use]
    pub fn with_jti_ttl(mut self, ttl: Duration) -> Self {
        self.jti_ttl = ttl;
        self
    }

    /// Overrides the redelivery delay of a transiently failed durable
    /// command (default: 5 s).
    #[must_use]
    pub fn with_nak_delay(mut self, delay: Duration) -> Self {
        self.nak_delay = delay;
        self
    }

    /// The declared command contracts.
    #[must_use]
    pub fn registry(&self) -> &CommandRegistry {
        &self.registry
    }

    /// Serves commands over core NATS through a queue group: every instance
    /// of the service joins the *same* `queue_group` on `filter`, so each
    /// command is delivered to exactly one instance. Responses travel on the
    /// request's `_INBOX` reply subject; a command published without a reply
    /// subject is still processed, its response dropped.
    ///
    /// This future runs until the subscription ends; run it inside a spawned
    /// task.
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription cannot be established — the
    /// only way `serve` stops. Individual command failures are answered to
    /// the caller, and a response that cannot be sent is logged and skipped
    /// while the loop keeps serving.
    pub async fn serve<T, R, F, Fut>(
        &self,
        bus: &EventBus,
        filter: &SubjectFilter,
        queue_group: &str,
        handler: F,
    ) -> SharedResult<()>
    where
        T: DeserializeOwned,
        R: Serialize,
        F: Fn(CommandRequest<T>) -> Fut,
        Fut: std::future::Future<Output = SharedResult<R>>,
    {
        let mut subscriber = bus
            .client()
            .queue_subscribe(filter.to_string(), queue_group.to_string())
            .await
            .map_err(|e| format!("failed to subscribe to `{filter}`: {e}"))?;
        tracing::info!(filter = %filter, queue_group, "serving commands");
        while let Some(message) = subscriber.next().await {
            let flow = self
                .process(
                    &message.subject,
                    message.headers.as_ref(),
                    &message.payload,
                    &handler,
                )
                .await;
            let bytes = match flow {
                CommandFlow::Final(bytes) | CommandFlow::Transient(bytes) => bytes,
            };
            let Some(reply) = message.reply else {
                tracing::debug!(
                    subject = %message.subject,
                    "the command carried no reply subject; its response is dropped"
                );
                continue;
            };
            if let Err(error) = bus.client().publish(reply, bytes.into()).await {
                tracing::warn!(
                    subject = %message.subject,
                    error = %error,
                    "the command response could not be sent; continuing to serve"
                );
            }
        }
        Ok(())
    }

    /// Serves commands from a JetStream durable pull consumer on a
    /// WorkQueue-retention command stream: every instance of the service
    /// shares the *same* durable name, so each command is processed by
    /// exactly one instance. A final outcome acknowledges the message; a
    /// transient failure negatively acknowledges it for redelivery after
    /// the guard's nak delay.
    ///
    /// This future runs until the consumer's message stream ends; run it
    /// inside a spawned task.
    ///
    /// # Errors
    ///
    /// Returns an error when the pull cannot be established; individual
    /// command failures are acknowledged or negatively acknowledged, never
    /// fatal to the loop.
    pub async fn serve_stream<T, R, F, Fut>(
        &self,
        consumer: &Consumer,
        handler: F,
    ) -> SharedResult<()>
    where
        T: DeserializeOwned,
        R: Serialize,
        F: Fn(CommandRequest<T>) -> Fut,
        Fut: std::future::Future<Output = SharedResult<R>>,
    {
        let mut messages = consumer.raw_messages().await?;
        tracing::info!("serving durable commands");
        while let Some(message) = messages.next().await {
            let message = match message {
                Ok(message) => message,
                Err(error) => {
                    tracing::warn!(error = %error, "the command pull failed; continuing");
                    continue;
                }
            };
            let flow = self
                .process(
                    &message.subject,
                    message.headers.as_ref(),
                    &message.payload,
                    &handler,
                )
                .await;
            match flow {
                CommandFlow::Final(_) => {
                    if let Err(error) = message.ack().await {
                        // The redelivery this causes replays the recorded
                        // outcome — the store is the authority.
                        tracing::warn!(error = %error, "a command ack could not be delivered");
                    }
                }
                CommandFlow::Transient(_) => {
                    if let Err(error) = message
                        .ack_with(async_nats::jetstream::AckKind::Nak(Some(self.nak_delay)))
                        .await
                    {
                        tracing::warn!(error = %error, "a command nak could not be delivered");
                    }
                }
            }
        }
        Ok(())
    }

    /// The full guarded pipeline of one received command; see the [module
    /// documentation](self). Shared by [`Self::serve`], [`Self::serve_stream`]
    /// and in-process application adapters (which mint the same IAM command
    /// proof and pass the same headers and payload bytes; `process` itself
    /// performs no transport I/O). Every path is fail-closed, and the proof
    /// is never logged.
    pub async fn process<T, R, F, Fut>(
        &self,
        raw_subject: &str,
        headers: Option<&HeaderMap>,
        payload: &[u8],
        handler: &F,
    ) -> CommandFlow
    where
        T: DeserializeOwned,
        R: Serialize,
        F: Fn(CommandRequest<T>) -> Fut,
        Fut: std::future::Future<Output = SharedResult<R>>,
    {
        // the command's own clock: its lifecycle line reports the elapsed time
        let started = Instant::now();
        // 1. the subject parses.
        let subject = match Subject::parse(raw_subject) {
            Ok(subject) => subject,
            Err(error) => {
                return self
                    .deny_final(
                        "events.command.malformed",
                        raw_subject,
                        None,
                        None,
                        format!("the command subject does not parse: {error}"),
                        Uuid::nil(),
                        started,
                    )
                    .await;
            }
        };
        // 2. the envelope parses (its id is the idempotence/correlation key;
        // its identity fields are never trusted).
        let envelope: EventEnvelope<T> = match serde_json::from_slice(payload) {
            Ok(envelope) => envelope,
            Err(error) => {
                return self
                    .deny_final(
                        "events.command.malformed",
                        raw_subject,
                        None,
                        None,
                        format!("the command envelope does not parse: {error}"),
                        Uuid::nil(),
                        started,
                    )
                    .await;
            }
        };
        let command_id = envelope.id;
        // 3. the proof header is present.
        let proof = match headers.and_then(|headers| headers.get(PROOF_HEADER)) {
            Some(proof) => proof.to_string(),
            None => {
                return self
                    .deny_final(
                        "events.command.authentication",
                        raw_subject,
                        None,
                        None,
                        "the command carries no publisher proof".to_string(),
                        command_id,
                        started,
                    )
                    .await;
            }
        };
        // 4. the proof verifies (signature and expiry, at the port).
        let claims = match self.verifier.verify(&proof).await {
            Ok(claims) => claims,
            Err(error) => {
                return self
                    .deny_final(
                        "events.command.authentication",
                        raw_subject,
                        None,
                        None,
                        format!("the publisher proof failed verification: {error}"),
                        command_id,
                        started,
                    )
                    .await;
            }
        };
        // 5. the bindings match the received message: exact subject, exact
        // payload bytes, unexpired. A token without the bindings is an
        // ordinary token, not a command proof.
        if let Some(denial) = Self::check_bindings(&claims, raw_subject, payload) {
            return self
                .deny_final(
                    "events.command.authentication",
                    raw_subject,
                    Some(&claims),
                    None,
                    denial,
                    command_id,
                    started,
                )
                .await;
        }
        // 6. the best-effort jti fast path: this instance already completed
        // this exact proof — replay the recorded outcome.
        if let Some(outcome) = self.jti_lookup(&claims.token_id) {
            self.audit_replay(&claims, &subject, command_id).await;
            return CommandFlow::Final(outcome);
        }
        // 7. the subject resolves against the declared contracts.
        let Some(resolved) = self.registry.resolve(&subject) else {
            return self
                .deny_final(
                    "events.command.undeclared",
                    raw_subject,
                    Some(&claims),
                    None,
                    format!("no action/resource contract is declared for `{raw_subject}`"),
                    command_id,
                    started,
                )
                .await;
        };
        let contract = resolved.contract;
        let resource = format!("{}::{}", contract.resource_kind, resolved.resource_id);
        // 8. the delegation chain verifies (ADR-0012), and a chain-valid
        // agent evaluates on behalf of its delegator.
        let mut principal = match self.verify_chain(&claims, &proof).await {
            Ok(principal) => principal,
            Err(ChainFailure::Denied(reason)) => {
                return self
                    .deny_final(
                        &contract.action,
                        raw_subject,
                        Some(&claims),
                        Some(&resource),
                        reason,
                        command_id,
                        started,
                    )
                    .await;
            }
            Err(ChainFailure::Source(error)) => {
                return self
                    .transient(
                        &contract.action,
                        raw_subject,
                        Some(&claims),
                        Some(&resource),
                        error,
                        command_id,
                        started,
                    )
                    .await;
            }
        };
        // A direct human publisher's roles are read fresh from IAM with the
        // verified proof as the self-read credential — never from the proof
        // or the payload. Machines and delegated agents never carry roles.
        if principal.kind == crate::command::PublisherKind::Human
            && principal.on_behalf_of.is_none()
            && let Some(source) = &self.human_roles
        {
            match source.roles(principal.id, &proof).await {
                Ok(Some(roles)) => principal.roles = roles,
                Ok(None) => {
                    return self
                        .deny_final(
                            &contract.action,
                            raw_subject,
                            Some(&claims),
                            Some(&resource),
                            "the human publisher is unknown or disabled in iam".to_string(),
                            command_id,
                            started,
                        )
                        .await;
                }
                Err(error) => {
                    return self
                        .transient(
                            &contract.action,
                            raw_subject,
                            Some(&claims),
                            Some(&resource),
                            format!(
                                "the human publisher's roles could not be loaded; the guard fails closed: {error}"
                            ),
                            command_id,
                            started,
                        )
                        .await;
                }
            }
        }
        // the effective principal (the delegator for a verified chain) is what
        // the executed line reports, and it moves into the request below
        let principal_id = principal.id;
        // 9. owner- and member-gated contracts resolve the resource's
        // attributes — the owners and the members — from the owning
        // service at decision time, never from client input. A
        // resolver that answers "unknown" denies uniformly; a failing
        // resolver fails closed. With no resolver registered the attributes
        // stay absent and neither gated arm of the policy can fire — the
        // org-admin arm, when the contract declares one, stays independent
        // of the resolver.
        let attributes = if contract.who.owner || contract.who.members {
            match &self.owners {
                None => None,
                Some(resolver) => {
                    match resolver
                        .resolve(&contract.resource_kind, &resolved.resource_id)
                        .await
                    {
                        Ok(Some(attributes)) => Some(attributes),
                        Ok(None) => {
                            return self
                                .deny_final(
                                    &contract.action,
                                    raw_subject,
                                    Some(&claims),
                                    Some(&resource),
                                    "the resource is unknown to the owner resolver".to_string(),
                                    command_id,
                                    started,
                                )
                                .await;
                        }
                        Err(error) => {
                            return self
                                .transient(
                                    &contract.action,
                                    raw_subject,
                                    Some(&claims),
                                    Some(&resource),
                                    format!("the owner attributes could not be resolved: {error}"),
                                    command_id,
                                    started,
                                )
                                .await;
                        }
                    }
                }
            }
        } else {
            None
        };
        // 10. the Cedar decision over the command contract.
        let decision = CommandDecision {
            principal: &principal,
            action: &contract.action,
            resource_kind: &contract.resource_kind,
            resource_id: &resolved.resource_id,
            subject: &subject,
            attributes: attributes.as_ref(),
        };
        let authorization = match self.authorizer.authorize(&decision).await {
            Ok(authorization) => authorization,
            Err(error) => {
                return self
                    .transient(
                        &contract.action,
                        raw_subject,
                        Some(&claims),
                        Some(&resource),
                        format!("the authorization could not be evaluated: {error}"),
                        command_id,
                        started,
                    )
                    .await;
            }
        };
        if !authorization.allowed {
            return self
                .deny_final(
                    &contract.action,
                    raw_subject,
                    Some(&claims),
                    Some(&resource),
                    authorization.reason,
                    command_id,
                    started,
                )
                .await;
        }
        // 11. the allow is audited — or withdrawn.
        let allow = with_chain(
            self.event(
                CommandAuditKind::Allow,
                &contract.action,
                raw_subject,
                Some(&resource),
            )
            .for_principal(claims.subject)
            .for_command(command_id)
            .with_reason(authorization.reason),
            &claims,
        );
        if let Err(error) = self.audit.audit(&allow).await {
            tracing::error!(error = %error, "a command allow could not be audited");
            return self
                .transient(
                    &contract.action,
                    raw_subject,
                    Some(&claims),
                    Some(&resource),
                    "the allow could not be audited, so it was withdrawn".to_string(),
                    command_id,
                    started,
                )
                .await;
        }
        // 12. the store decides: replay, wait, or execute.
        let outcome = match self.store.begin(command_id).await {
            Ok(CommandBegin::Replay(outcome)) => {
                self.jti_learn(&claims.token_id, &outcome);
                self.audit_replay(&claims, &subject, command_id).await;
                if let Err(error) = self
                    .store
                    .publish_recorded(command_id, &subject, &outcome)
                    .await
                {
                    tracing::warn!(
                        error = %error,
                        command_id = %command_id,
                        "the replayed command reply could not be published"
                    );
                }
                return CommandFlow::Final(outcome);
            }
            Ok(CommandBegin::InProgress) => {
                return self
                    .transient(
                        &contract.action,
                        raw_subject,
                        Some(&claims),
                        Some(&resource),
                        "the command is being processed; retry later".to_string(),
                        command_id,
                        started,
                    )
                    .await;
            }
            Ok(CommandBegin::Fresh) => {
                let request = CommandRequest {
                    command_id,
                    subject: subject.clone(),
                    resource_id: resolved.resource_id.clone(),
                    envelope,
                    principal,
                };
                match handler(request).await {
                    Ok(response) => match serde_json::to_vec(&crate::command::CommandReply::ok(
                        command_id, response,
                    )) {
                        Ok(bytes) => bytes,
                        Err(error) => serde_json::to_vec(&crate::command::CommandReply::<
                            serde_json::Value,
                        >::err(
                            command_id,
                            format!("the command response could not be serialized: {error}"),
                        ))
                        .expect("a string error reply always serializes"),
                    },
                    Err(error) => {
                        if let Some(transient) = error.downcast_ref::<TransientCommandError>() {
                            return self
                                .transient(
                                    &contract.action,
                                    raw_subject,
                                    Some(&claims),
                                    Some(&resource),
                                    transient.0.clone(),
                                    command_id,
                                    started,
                                )
                                .await;
                        }
                        serde_json::to_vec(&crate::command::CommandReply::<serde_json::Value>::err(
                            command_id,
                            error.to_string(),
                        ))
                        .expect("a string error reply always serializes")
                    }
                }
            }
            Err(error) => {
                return self
                    .transient(
                        &contract.action,
                        raw_subject,
                        Some(&claims),
                        Some(&resource),
                        format!("the idempotence store could not decide: {error}"),
                        command_id,
                        started,
                    )
                    .await;
            }
        };
        // 13. the outcome is recorded — atomically with the service's state
        // change where the service has one (see the port's contract).
        if let Err(error) = self.store.complete(command_id, &outcome).await {
            tracing::error!(error = %error, command_id = %command_id, "a command outcome could not be recorded");
            return self
                .transient(
                    &contract.action,
                    raw_subject,
                    Some(&claims),
                    Some(&resource),
                    "the command outcome could not be recorded; a redelivery replays or safely re-executes it"
                        .to_string(),
                    command_id,
                    started,
                )
                .await;
        }
        if let Err(error) = self
            .store
            .publish_recorded(command_id, &subject, &outcome)
            .await
        {
            tracing::warn!(
                error = %error,
                command_id = %command_id,
                "the recorded command reply could not be published; a redelivery replays it"
            );
        }
        self.jti_learn(&claims.token_id, &outcome);
        CommandLine {
            command_id,
            subject: raw_subject,
            action: &contract.action,
            started,
        }
        .executed(principal_id);
        CommandFlow::Final(outcome)
    }

    /// The proof bindings: exact subject, exact payload bytes, unexpired.
    /// `None` means the bindings hold.
    fn check_bindings(
        claims: &PublisherClaims,
        raw_subject: &str,
        payload: &[u8],
    ) -> Option<String> {
        match &claims.audience {
            None => {
                return Some(
                    "the token carries no audience binding; an ordinary token is not a command proof"
                        .to_string(),
                );
            }
            Some(audience) if audience != raw_subject => {
                return Some(format!(
                    "the proof names another audience, not `{raw_subject}`"
                ));
            }
            Some(_) => {}
        }
        let expected = payload_hash(payload);
        match &claims.payload_hash {
            None => {
                return Some(
                    "the token carries no payload binding; an ordinary token is not a command proof"
                        .to_string(),
                );
            }
            Some(bound) if bound != &expected => {
                return Some("the proof does not cover these payload bytes".to_string());
            }
            Some(_) => {}
        }
        if claims.expires_at <= chrono::Utc::now() {
            return Some("the proof expired".to_string());
        }
        None
    }

    /// The ADR-0012 chain verification: an agent always acts through a
    /// delegation, the record must exist, be unrevoked and unexpired, agent
    /// and delegator must match the proof, and the proof's scopes must stay
    /// within the delegation's. A valid chain evaluates on behalf of the
    /// delegator — roles stripped, the delegation's fresh scopes.
    async fn verify_chain(
        &self,
        claims: &PublisherClaims,
        proof: &str,
    ) -> Result<EffectivePrincipal, ChainFailure> {
        let direct = || EffectivePrincipal {
            id: claims.subject,
            kind: claims.kind,
            roles: Vec::new(),
            scopes: claims.scopes.clone(),
            on_behalf_of: None,
        };
        let Some(actor) = &claims.on_behalf_of else {
            if claims.kind == crate::command::PublisherKind::Agent {
                return Err(ChainFailure::Denied(
                    "an agent always acts through a delegation; the proof names none".to_string(),
                ));
            }
            return Ok(direct());
        };
        let Some(delegation_id) = actor.delegation_id else {
            return Err(ChainFailure::Denied(
                "the proof names an actor without a delegation record id — the chain cannot be verified"
                    .to_string(),
            ));
        };
        let delegation = match self.delegations.delegation(delegation_id, proof).await {
            Ok(Some(delegation)) => delegation,
            Ok(None) => {
                return Err(ChainFailure::Denied(
                    "the delegation no longer exists".to_string(),
                ));
            }
            Err(error) => {
                return Err(ChainFailure::Source(format!(
                    "the delegation could not be loaded; the guard fails closed: {error}"
                )));
            }
        };
        if delegation.revoked {
            return Err(ChainFailure::Denied(
                "the delegation was revoked".to_string(),
            ));
        }
        if delegation.expires_at <= chrono::Utc::now() {
            return Err(ChainFailure::Denied("the delegation expired".to_string()));
        }
        if delegation.agent_id != claims.subject {
            return Err(ChainFailure::Denied(
                "the proof's agent does not match its delegation — the chain is broken".to_string(),
            ));
        }
        if delegation.delegator_id != actor.id {
            return Err(ChainFailure::Denied(
                "the proof's delegator does not match its delegation — the chain is broken"
                    .to_string(),
            ));
        }
        if !claims
            .scopes
            .iter()
            .all(|scope| delegation.scopes.contains(scope))
        {
            return Err(ChainFailure::Denied(
                "the proof's scopes exceed its delegation".to_string(),
            ));
        }
        // Evaluate on behalf of: the delegator is the authority being
        // exercised — roles are never delegated (stripped, so no chain
        // escalates to admin), and the delegation's fresh scopes ride the
        // principal (the record is the source of truth over the claims).
        Ok(EffectivePrincipal {
            id: delegation.delegator_id,
            kind: actor.kind,
            roles: Vec::new(),
            scopes: delegation.scopes.clone(),
            on_behalf_of: Some(crate::command::DelegationActor {
                id: delegation.delegator_id,
                kind: actor.kind,
                delegation_id: Some(delegation.id),
            }),
        })
    }

    /// The jti fast path: the outcome this instance recorded for the proof,
    /// when it is still fresh.
    fn jti_lookup(&self, token_id: &Uuid) -> Option<Vec<u8>> {
        let mut cache = self
            .jti
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ttl = self.jti_ttl;
        cache.retain(|_, (_, at)| at.elapsed() < ttl);
        cache.get(token_id).map(|(outcome, _)| outcome.clone())
    }

    /// Learns a completed proof into the jti cache (best-effort: capped,
    /// expiring, never authoritative).
    fn jti_learn(&self, token_id: &Uuid, outcome: &[u8]) {
        let mut cache = self
            .jti
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() >= JTI_CACHE_CAP && !cache.contains_key(token_id) {
            return;
        }
        cache.insert(*token_id, (outcome.to_vec(), Instant::now()));
    }

    /// Builds an audit event attributed to this service, on this subject.
    fn event(
        &self,
        kind: CommandAuditKind,
        action: &str,
        raw_subject: &str,
        resource: Option<&str>,
    ) -> CommandAuditEvent {
        let event = CommandAuditEvent::new(kind, &self.service)
            .with_action(action)
            .on_subject(raw_subject);
        match resource {
            Some(resource) => event.with_resource(resource),
            None => event.with_resource(raw_subject),
        }
    }

    /// Audits an idempotent replay: allowed, and the reason says why no
    /// handler ran. The replay's lifecycle line lives here too, so a replay is
    /// logged exactly once whichever path found it (the jti fast path or the
    /// store). Its `action` is the replay's own label, the same one its audit
    /// event carries: the fast path runs before the contract resolves.
    async fn audit_replay(&self, claims: &PublisherClaims, subject: &Subject, command_id: Uuid) {
        tracing::info!(
            command_id = %command_id,
            subject = %subject,
            action = REPLAY_ACTION,
            "the command was replayed"
        );
        let event = with_chain(
            self.event(
                CommandAuditKind::Allow,
                "events.command.replay",
                &subject.to_string(),
                None,
            )
            .for_principal(claims.subject)
            .for_command(command_id)
            .with_reason("idempotent replay: the recorded outcome stands, the handler did not run"),
            claims,
        );
        if let Err(error) = self.audit.audit(&event).await {
            tracing::warn!(error = %error, "a replay could not be audited");
        }
    }

    /// Audits a denial and returns the final flow carrying the error reply.
    /// An audit failure is logged — the decision was deny either way.
    // The funnel carries the decision's own inputs (action, subject, claims,
    // resource, reason, command id) plus the arrival instant its line reports:
    // grouping them would restructure every call site for a lint.
    #[allow(clippy::too_many_arguments)]
    async fn deny_final(
        &self,
        action: &str,
        raw_subject: &str,
        claims: Option<&PublisherClaims>,
        resource: Option<&str>,
        reason: String,
        command_id: Uuid,
        started: Instant,
    ) -> CommandFlow {
        let mut event = self
            .event(CommandAuditKind::Deny, action, raw_subject, resource)
            .with_reason(reason.clone());
        if command_id != Uuid::nil() {
            event = event.for_command(command_id);
        }
        if let Some(claims) = claims {
            event = with_chain(event.for_principal(claims.subject), claims);
        }
        if let Err(error) = self.audit.audit(&event).await {
            tracing::warn!(error = %error, "a command deny could not be audited");
        }
        CommandLine {
            command_id,
            subject: raw_subject,
            action,
            started,
        }
        .denied(claims.map(|claims| claims.subject), &reason);
        CommandFlow::Final(reply_err(command_id, reason))
    }

    /// Builds the error reply bytes for a transient failure and audits the
    /// denial-of-service (a failure to audit it is logged — the safe
    /// outcome already stands: the handler did not run).
    // The funnel carries the decision's own inputs (action, subject, claims,
    // resource, reason, command id) plus the arrival instant its line reports:
    // grouping them would restructure every call site for a lint.
    #[allow(clippy::too_many_arguments)]
    async fn transient(
        &self,
        action: &str,
        raw_subject: &str,
        claims: Option<&PublisherClaims>,
        resource: Option<&str>,
        reason: String,
        command_id: Uuid,
        started: Instant,
    ) -> CommandFlow {
        let mut event = self
            .event(CommandAuditKind::Deny, action, raw_subject, resource)
            .with_reason(format!(
                "transient failure, the command was not executed: {reason}"
            ));
        if command_id != Uuid::nil() {
            event = event.for_command(command_id);
        }
        if let Some(claims) = claims {
            event = with_chain(event.for_principal(claims.subject), claims);
        }
        if let Err(error) = self.audit.audit(&event).await {
            tracing::warn!(error = %error, "a transient command failure could not be audited");
        }
        CommandLine {
            command_id,
            subject: raw_subject,
            action,
            started,
        }
        .transient(&reason);
        CommandFlow::Transient(reply_err(command_id, reason))
    }
}

/// The replay's action label, exactly the one its audit event carries
/// ([`CommandGuard::audit_replay`]): the jti fast path runs before the contract
/// resolves, so the label cannot be the command's own action.
const REPLAY_ACTION: &str = "events.command.replay";

/// One command's lifecycle line: its id, the subject it arrived on, the action
/// and the instant [`CommandGuard::process`] measured. Each terminal path emits
/// exactly one of these; the publisher proof and the token are never part of it
/// — no field here could carry one.
struct CommandLine<'a> {
    /// The command envelope id (`Uuid::nil()` until the envelope parses).
    command_id: Uuid,
    /// The subject the command arrived on, as received.
    subject: &'a str,
    /// The declared action, or the guard's own label for a malformed command.
    action: &'a str,
    /// When the command reached [`CommandGuard::process`].
    started: Instant,
}

impl CommandLine<'_> {
    /// Executed: the handler ran and the outcome was recorded. `principal` is
    /// the effective one — the delegator for a verified chain.
    fn executed(&self, principal: Uuid) {
        tracing::info!(
            command_id = %self.command_id,
            subject = %self.subject,
            action = %self.action,
            principal = %principal,
            duration_ms = self.started.elapsed().as_secs_f64() * 1000.0,
            "the command was executed"
        );
    }

    /// Denied for good, with the publisher principal when the proof verified
    /// and the reason the decision gives.
    fn denied(&self, principal: Option<Uuid>, reason: &str) {
        // the principal is only known once a proof verified: the field is
        // present when it is, absent otherwise — never a placeholder value
        match principal {
            Some(principal) => tracing::warn!(
                command_id = %self.command_id,
                subject = %self.subject,
                action = %self.action,
                principal = %principal,
                reason = %reason,
                "the command was denied"
            ),
            None => tracing::warn!(
                command_id = %self.command_id,
                subject = %self.subject,
                action = %self.action,
                reason = %reason,
                "the command was denied"
            ),
        }
    }

    /// Transiently failed: a source the decision needed did not answer, so the
    /// handler never ran and a redelivery may succeed.
    fn transient(&self, reason: &str) {
        tracing::warn!(
            command_id = %self.command_id,
            subject = %self.subject,
            action = %self.action,
            reason = %reason,
            "the command failed transiently"
        );
    }
}

/// A chain verification failure: a denial (the chain is broken) or a source
/// error (the delegation could not be loaded — fail closed, retry later).
enum ChainFailure {
    /// The chain is broken; the reason names the break.
    Denied(String),
    /// The delegation source could not answer.
    Source(String),
}

/// The error reply bytes for a command that never produced a handler
/// outcome.
fn reply_err(command_id: Uuid, reason: String) -> Vec<u8> {
    serde_json::to_vec(&crate::command::CommandReply::<serde_json::Value>::err(
        command_id, reason,
    ))
    .expect("a string error reply always serializes")
}

/// Sets the on-behalf-of chain fields of an audit event from the verified
/// claims: the delegator as the actor, the delegation record id.
fn with_chain(mut event: CommandAuditEvent, claims: &PublisherClaims) -> CommandAuditEvent {
    if let Some(actor) = &claims.on_behalf_of {
        event.actor_id = Some(actor.id);
        event.delegation_id = actor.delegation_id;
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{CommandContract, CommandWho, PublisherKind, command_subject};
    use crate::subject::Version;
    use tracing_subscriber::layer::SubscriberExt;

    /// A registry with one exec contract, for the unit tests below.
    fn registry() -> CommandRegistry {
        CommandRegistry::new(vec![CommandContract {
            domain: "sandbox".to_string(),
            version: Version::V0,
            kind: "env".to_string(),
            connector: None,
            verb: "exec".to_string(),
            action: "sandbox.env.exec".to_string(),
            resource_kind: "Environment".to_string(),
            who: CommandWho::default(),
        }])
        .expect("the test registry builds")
    }

    #[test]
    fn bindings_require_a_command_proof() {
        let subject = "sandbox.v0.env.abc.cmd.exec";
        let payload = b"{}";
        let mut claims = PublisherClaims {
            subject: Uuid::now_v7(),
            kind: PublisherKind::Machine,
            scopes: Vec::new(),
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            token_id: Uuid::now_v7(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
        };
        // An ordinary token (no bindings) is not a command proof.
        assert!(CommandGuard::check_bindings(&claims, subject, payload).is_some());
        claims.audience = Some(subject.to_string());
        assert!(CommandGuard::check_bindings(&claims, subject, payload).is_some());
        claims.payload_hash = Some(payload_hash(payload));
        assert!(CommandGuard::check_bindings(&claims, subject, payload).is_none());
        // Wrong subject, wrong payload, expired: every binding bites.
        assert!(
            CommandGuard::check_bindings(&claims, "sandbox.v0.env.abc.cmd.destroy", payload)
                .is_some()
        );
        assert!(CommandGuard::check_bindings(&claims, subject, b"{\"other\":true}").is_some());
        claims.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
        assert!(CommandGuard::check_bindings(&claims, subject, payload).is_some());
    }

    #[test]
    fn the_jti_cache_is_bounded_and_expiring() {
        let guard = CommandGuard::new(
            registry(),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            "test",
        )
        .with_jti_ttl(Duration::from_millis(20));
        let jti = Uuid::now_v7();
        assert!(guard.jti_lookup(&jti).is_none());
        guard.jti_learn(&jti, b"outcome");
        assert_eq!(guard.jti_lookup(&jti), Some(b"outcome".to_vec()));
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            guard.jti_lookup(&jti).is_none(),
            "entries expire with the proof TTL"
        );
    }

    /// A port that panics when reached — the unit tests never touch the
    /// network-facing ports.
    struct Unreachable;

    impl crate::command::ProofVerifier for Unreachable {
        fn verify<'a>(
            &'a self,
            _proof: &'a str,
        ) -> crate::command::BoxFuture<'a, SharedResult<PublisherClaims>> {
            Box::pin(async { unreachable!("the unit tests never verify") })
        }
    }

    impl DelegationSource for Unreachable {
        fn delegation<'a>(
            &'a self,
            _delegation_id: Uuid,
            _proof: &'a str,
        ) -> crate::command::BoxFuture<'a, SharedResult<Option<crate::command::CommandDelegation>>>
        {
            Box::pin(async { unreachable!("the unit tests never load delegations") })
        }
    }

    impl CommandAuthorizer for Unreachable {
        fn authorize<'a>(
            &'a self,
            _decision: &'a CommandDecision<'a>,
        ) -> crate::command::BoxFuture<'a, SharedResult<crate::command::CommandAuthorization>>
        {
            Box::pin(async { unreachable!("the unit tests never authorize") })
        }
    }

    impl crate::command::CommandAuditSink for Unreachable {
        fn audit<'a>(
            &'a self,
            _event: &'a CommandAuditEvent,
        ) -> crate::command::BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { unreachable!("the unit tests never audit") })
        }
    }

    impl IdempotencyStore for Unreachable {
        fn begin<'a>(
            &'a self,
            _command_id: Uuid,
        ) -> crate::command::BoxFuture<'a, SharedResult<CommandBegin>> {
            Box::pin(async { unreachable!("the unit tests never begin") })
        }

        fn complete<'a>(
            &'a self,
            _command_id: Uuid,
            _outcome: &'a [u8],
        ) -> crate::command::BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { unreachable!("the unit tests never complete") })
        }
    }

    // -----------------------------------------------------------------
    // Ownership (ADR-0012): the owner arm of the policy, and the guard's
    // resolver composition.
    // -----------------------------------------------------------------

    /// The route-contract shape of an owner-gated exec command, the way a
    /// service feeds iam's policy generator.
    fn owner_route_contract() -> aioverload_iam::guard::RouteContract {
        aioverload_iam::guard::RouteContract {
            method: "NATS".to_string(),
            path: "sandbox.v0.envown.*.cmd.exec".to_string(),
            operation_id: "sandbox.envown.exec".to_string(),
            action: "sandbox.envown.exec".to_string(),
            resource: aioverload_iam::guard::ResourceSpec {
                kind: "Environment".to_string(),
                selector: aioverload_iam::guard::ResourceSelector::Literal {
                    id: "subject".to_string(),
                },
            },
            access: aioverload_iam::guard::Access::SignedIn,
            who: aioverload_iam::guard::Who {
                roles: vec!["org-admin".to_string()],
                self_resource: false,
                owner: true,
                members: false,
            },
        }
    }

    /// A principal of the given roles, for the Cedar-level decisions.
    fn iam_principal(roles: &[&str]) -> aioverload_iam::principal::Principal {
        let mut principal = aioverload_iam::principal::Principal::new(
            Uuid::now_v7(),
            aioverload_iam::principal::PrincipalKind::Machine,
            "tester",
        );
        principal.roles = roles.iter().map(|role| role.to_string()).collect();
        principal
    }

    /// The generated baseline policy carries the owner clause and an
    /// org-admin arm independent of it, and the schema declares the owner
    /// attribute on the gated kind.
    #[test]
    fn owner_policies_carry_an_independent_admin_arm() -> SharedResult<()> {
        let generated = aioverload_iam::policy_gen::generate(&[owner_route_contract()])?;
        assert_eq!(generated.policies.len(), 1);
        let policy = &generated.policies[0].cedar;
        assert!(
            policy.contains("principal.roles.contains(\"org-admin\")"),
            "the org-admin arm renders: {policy}"
        );
        assert!(
            policy.contains("resource.owner.contains(principal.id)"),
            "the owner clause renders: {policy}"
        );
        assert!(
            policy.contains(" || "),
            "the arms are independent (either suffices): {policy}"
        );
        let attributes =
            &generated.schema["AiOverload"]["entityTypes"]["Environment"]["shape"]["attributes"];
        assert_eq!(
            attributes["owner"]["type"], "Set",
            "the gated kind declares the owner attribute: {attributes}"
        );
        assert_eq!(
            attributes["owner"]["required"], false,
            "the attribute is optional — absent attributes fail closed: {attributes}"
        );
        Ok(())
    }

    /// The arms decide over the real Cedar engine: the org-admin arm allows
    /// with and without resolved attributes (it never depends on the
    /// resolver), the owner arm allows exactly the resolved owners, and a
    /// foreign principal or an absent attribute denies.
    #[tokio::test]
    async fn the_owner_and_admin_arms_decide_over_real_cedar() -> SharedResult<()> {
        let generated = aioverload_iam::policy_gen::generate(&[owner_route_contract()])?;
        let store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        store.reload(&generated.schema, &generated.policies)?;
        let authorizer = aioverload_iam::authorizer::Authorizer::new(store);
        let env = Uuid::now_v7();
        let admin = iam_principal(&["org-admin"]);
        let owner = iam_principal(&[]);
        let foreign = iam_principal(&[]);
        let attributes = |owners: Vec<Uuid>| aioverload_iam::resource::ResourceAttributes {
            owner: owners,
            ..aioverload_iam::resource::ResourceAttributes::default()
        };
        async fn decide(
            authorizer: &aioverload_iam::authorizer::Authorizer,
            principal: &aioverload_iam::principal::Principal,
            resource: aioverload_iam::authorizer::Resource,
        ) -> aioverload_iam::authorizer::Decision {
            authorizer
                .authorize(
                    principal,
                    "sandbox.envown.exec",
                    &resource,
                    &aioverload_iam::authorizer::AuthContext::default(),
                )
                .await
        }
        // The org-admin arm is resolver-independent: no attributes at all...
        let decision = decide(
            &authorizer,
            &admin,
            aioverload_iam::authorizer::Resource::new("Environment", env.to_string()),
        )
        .await;
        assert!(decision.allowed, "admin without a resolver: {decision:?}");
        // ...and attributes that do not name the admin.
        let decision = decide(
            &authorizer,
            &admin,
            aioverload_iam::authorizer::Resource::with_attributes(
                "Environment",
                env.to_string(),
                attributes(vec![Uuid::now_v7()]),
            ),
        )
        .await;
        assert!(decision.allowed, "admin with a resolver: {decision:?}");
        // The owner arm allows exactly the resolved owners.
        let decision = decide(
            &authorizer,
            &owner,
            aioverload_iam::authorizer::Resource::with_attributes(
                "Environment",
                env.to_string(),
                attributes(vec![owner.id]),
            ),
        )
        .await;
        assert!(decision.allowed, "the owner allows: {decision:?}");
        // A foreign principal denies, named owners or not.
        for resource in [
            aioverload_iam::authorizer::Resource::with_attributes(
                "Environment",
                env.to_string(),
                attributes(vec![owner.id]),
            ),
            aioverload_iam::authorizer::Resource::new("Environment", env.to_string()),
        ] {
            let decision = decide(&authorizer, &foreign, resource).await;
            assert!(
                !decision.allowed,
                "the foreign principal denies: {decision:?}"
            );
        }
        Ok(())
    }

    struct FixedRoleSource {
        answer: Result<Option<Vec<String>>, &'static str>,
        calls: Mutex<usize>,
    }

    impl HumanRoleSource for FixedRoleSource {
        fn roles<'a>(
            &'a self,
            _principal_id: Uuid,
            proof: &'a str,
        ) -> crate::command::BoxFuture<'a, SharedResult<Option<Vec<String>>>> {
            Box::pin(async move {
                assert_eq!(
                    proof, "test-proof",
                    "the proof itself is the read credential"
                );
                *self.calls.lock().unwrap() += 1;
                self.answer.clone().map_err(Into::into)
            })
        }
    }

    #[tokio::test]
    async fn direct_human_roles_come_from_the_fresh_source_and_machines_skip_it() {
        for (kind, answer, expected_runs, expected_calls, expected_transient) in [
            (
                PublisherKind::Human,
                Ok(Some(vec!["org-admin".to_string()])),
                1,
                1,
                false,
            ),
            (PublisherKind::Human, Ok(None), 0, 1, false),
            (PublisherKind::Human, Err("iam down"), 0, 1, true),
            (
                PublisherKind::Machine,
                Err("must not be called"),
                1,
                0,
                false,
            ),
        ] {
            let subject = command_subject(
                "sandbox",
                Version::V0,
                "env",
                Uuid::now_v7().to_string(),
                "exec",
            )
            .unwrap();
            let payload = serde_json::to_vec(&EventEnvelope::new(
                "caller",
                serde_json::json!({ "command": "pytest -q" }),
            ))
            .unwrap();
            let claims = PublisherClaims {
                subject: Uuid::now_v7(),
                kind,
                scopes: Vec::new(),
                on_behalf_of: None,
                audience: Some(subject.to_string()),
                payload_hash: Some(payload_hash(&payload)),
                token_id: Uuid::now_v7(),
                expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
            };
            let source = Arc::new(FixedRoleSource {
                answer,
                calls: Mutex::new(0),
            });
            let authorizer = Arc::new(RecordingAuthorizer::default());
            let guard = CommandGuard::new(
                registry(),
                Arc::new(FixedVerifier { claims }),
                Arc::new(Unreachable),
                authorizer.clone(),
                Arc::new(RecordingAudit::default()),
                Arc::new(FreshStore),
                "test",
            )
            .with_human_roles(Some(source.clone()));
            let runs = Arc::new(Mutex::new(0usize));
            let counter = runs.clone();
            let mut headers = HeaderMap::new();
            headers.insert(PROOF_HEADER, "test-proof");
            let flow = guard
                .process::<serde_json::Value, serde_json::Value, _, _>(
                    &subject.to_string(),
                    Some(&headers),
                    &payload,
                    &move |_request| {
                        let counter = counter.clone();
                        async move {
                            *counter.lock().unwrap() += 1;
                            Ok(serde_json::json!({ "ok": true }))
                        }
                    },
                )
                .await;
            assert_eq!(
                matches!(flow, CommandFlow::Transient(_)),
                expected_transient,
                "Final for allow/deny, Transient for an unavailable role source"
            );
            assert_eq!(*runs.lock().unwrap(), expected_runs);
            assert_eq!(*source.calls.lock().unwrap(), expected_calls);
            if expected_runs == 1 {
                let seen_roles = authorizer.roles.lock().unwrap();
                let expected_roles: Vec<String> = if kind == PublisherKind::Human {
                    vec!["org-admin".to_string()]
                } else {
                    Vec::new()
                };
                assert_eq!(
                    seen_roles.as_slice(),
                    &[expected_roles],
                    "the fresh roles reach Cedar for the human, empty for the machine"
                );
            } else {
                assert!(
                    authorizer.roles.lock().unwrap().is_empty(),
                    "a denied or transient human never reaches Cedar"
                );
            }
        }
    }

    /// A verifier returning fixed claims — the composition tests drive the
    /// pipeline without a network.
    struct FixedVerifier {
        /// The claims every proof verifies to.
        claims: PublisherClaims,
    }

    impl crate::command::ProofVerifier for FixedVerifier {
        fn verify<'a>(
            &'a self,
            _proof: &'a str,
        ) -> crate::command::BoxFuture<'a, SharedResult<PublisherClaims>> {
            Box::pin(async move { Ok(self.claims.clone()) })
        }
    }

    /// An authorizer recording the attributes each decision carried, and
    /// allowing everything — the composition tests assert what the guard
    /// hands over, the Cedar fail-closed semantics are proven above.
    #[derive(Default)]
    struct RecordingAuthorizer {
        /// The attributes seen per decision.
        seen: Mutex<Vec<Option<crate::command::OwnerAttributes>>>,
        /// The principal roles seen per decision.
        roles: Mutex<Vec<Vec<String>>>,
    }

    impl CommandAuthorizer for RecordingAuthorizer {
        fn authorize<'a>(
            &'a self,
            decision: &'a CommandDecision<'a>,
        ) -> crate::command::BoxFuture<'a, SharedResult<crate::command::CommandAuthorization>>
        {
            Box::pin(async move {
                self.roles
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(decision.principal.roles.clone());
                self.seen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(decision.attributes.cloned());
                Ok(crate::command::CommandAuthorization {
                    allowed: true,
                    reason: "recorded".to_string(),
                })
            })
        }
    }

    /// An audit sink recording every event.
    #[derive(Default)]
    struct RecordingAudit {
        /// The recorded events.
        events: Mutex<Vec<CommandAuditEvent>>,
    }

    impl crate::command::CommandAuditSink for RecordingAudit {
        fn audit<'a>(
            &'a self,
            event: &'a CommandAuditEvent,
        ) -> crate::command::BoxFuture<'a, SharedResult<()>> {
            Box::pin(async move {
                self.events
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(event.clone());
                Ok(())
            })
        }
    }

    /// A store that always begins fresh.
    struct FreshStore;

    impl IdempotencyStore for FreshStore {
        fn begin<'a>(
            &'a self,
            _command_id: Uuid,
        ) -> crate::command::BoxFuture<'a, SharedResult<CommandBegin>> {
            Box::pin(async { Ok(CommandBegin::Fresh) })
        }

        fn complete<'a>(
            &'a self,
            _command_id: Uuid,
            _outcome: &'a [u8],
        ) -> crate::command::BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// An owner resolver over a fixed answer: owners, unknown, or failing.
    struct MapOwners {
        /// The owners to answer, or `None` for "unknown resource".
        owners: Option<Vec<Uuid>>,
        /// Whether the resolver fails instead of answering.
        fail: bool,
    }

    impl OwnerResolver for MapOwners {
        fn resolve<'a>(
            &'a self,
            _kind: &'a str,
            _id: &'a str,
        ) -> crate::command::BoxFuture<'a, SharedResult<Option<crate::command::OwnerAttributes>>>
        {
            Box::pin(async move {
                if self.fail {
                    return Err("the owner store is down".into());
                }
                Ok(self
                    .owners
                    .clone()
                    .map(|owner| crate::command::OwnerAttributes {
                        owner,
                        members: Vec::new(),
                    }))
            })
        }
    }

    /// A registry with one owner-gated exec contract.
    fn owner_registry() -> CommandRegistry {
        CommandRegistry::new(vec![CommandContract {
            domain: "sandbox".to_string(),
            version: Version::V0,
            kind: "envown".to_string(),
            connector: None,
            verb: "exec".to_string(),
            action: "sandbox.envown.exec".to_string(),
            resource_kind: "Environment".to_string(),
            who: CommandWho {
                roles: vec!["org-admin".to_string()],
                owner: true,
                members: false,
            },
        }])
        .expect("the owner registry builds")
    }

    /// Drives one command through the guard's pipeline with the given
    /// registry, subject kind and resolver, returning the flow, the
    /// authorizer's records, the audit events and the handler run count.
    async fn drive_with(
        registry: CommandRegistry,
        kind: &str,
        resolver: Option<Arc<dyn OwnerResolver>>,
    ) -> (
        CommandFlow,
        Vec<Option<crate::command::OwnerAttributes>>,
        Vec<CommandAuditEvent>,
        usize,
    ) {
        let subject = command_subject(
            "sandbox",
            Version::V0,
            kind,
            Uuid::now_v7().to_string(),
            "exec",
        )
        .expect("the command subject builds");
        let payload = serde_json::to_vec(&EventEnvelope::new(
            "launcher-service",
            serde_json::json!({ "command": "pytest -q" }),
        ))
        .expect("the envelope serializes");
        let publisher = Uuid::now_v7();
        let claims = PublisherClaims {
            subject: publisher,
            kind: PublisherKind::Machine,
            scopes: Vec::new(),
            on_behalf_of: None,
            audience: Some(subject.to_string()),
            payload_hash: Some(payload_hash(&payload)),
            token_id: Uuid::now_v7(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
        };
        let authorizer = Arc::new(RecordingAuthorizer::default());
        let audit = Arc::new(RecordingAudit::default());
        let mut guard = CommandGuard::new(
            registry,
            Arc::new(FixedVerifier { claims }),
            Arc::new(Unreachable),
            authorizer.clone(),
            audit.clone(),
            Arc::new(FreshStore),
            "test",
        );
        if let Some(resolver) = resolver {
            guard = guard.with_owners(Some(resolver));
        }
        let runs = Arc::new(Mutex::new(0usize));
        let counter = runs.clone();
        let mut headers = HeaderMap::new();
        headers.insert(PROOF_HEADER, "test-proof");
        let flow = guard
            .process::<serde_json::Value, serde_json::Value, _, _>(
                &subject.to_string(),
                Some(&headers),
                &payload,
                &move |_request| {
                    let counter = counter.clone();
                    async move {
                        *counter
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) += 1;
                        Ok(serde_json::json!({ "ok": true }))
                    }
                },
            )
            .await;
        let seen = authorizer
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let events = audit
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let runs = *runs.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        (flow, seen, events, runs)
    }

    /// Drives one command through the guard's pipeline with the given
    /// resolver, on the owner-gated registry.
    async fn drive(
        resolver: Option<Arc<dyn OwnerResolver>>,
    ) -> (
        CommandFlow,
        Vec<Option<crate::command::OwnerAttributes>>,
        Vec<CommandAuditEvent>,
        usize,
    ) {
        drive_with(owner_registry(), "envown", resolver).await
    }

    /// The resolver's attributes reach the decision, fresh per command.
    #[tokio::test]
    async fn owner_attributes_reach_the_decision() {
        let owners = vec![Uuid::now_v7()];
        let (flow, seen, _events, runs) = drive(Some(Arc::new(MapOwners {
            owners: Some(owners.clone()),
            fail: false,
        })))
        .await;
        assert!(matches!(flow, CommandFlow::Final(_)));
        assert_eq!(runs, 1, "the handler ran");
        assert_eq!(
            seen,
            vec![Some(crate::command::OwnerAttributes {
                owner: owners,
                members: Vec::new(),
            })],
            "the decision carried the resolved owners"
        );
    }

    /// With no resolver registered the decision still evaluates, with the
    /// attributes absent — the owner arm cannot fire (fail closed, proven
    /// over real Cedar above) and the admin arm stays independent.
    #[tokio::test]
    async fn no_resolver_leaves_the_attributes_absent() {
        let (_flow, seen, _events, runs) = drive(None).await;
        assert_eq!(runs, 1);
        assert_eq!(seen, vec![None], "no attributes without a resolver");
    }

    /// A resolver answering "unknown" denies uniformly, before any Cedar
    /// call, and the handler never runs.
    #[tokio::test]
    async fn unknown_resource_denies_uniformly() {
        let (flow, seen, events, runs) = drive(Some(Arc::new(MapOwners {
            owners: None,
            fail: false,
        })))
        .await;
        let CommandFlow::Final(bytes) = flow else {
            panic!("an unknown resource is a final deny");
        };
        let reply: crate::command::CommandReply<serde_json::Value> =
            serde_json::from_slice(&bytes).expect("the reply parses");
        let crate::command::CommandOutcome::Err(reason) = reply.outcome else {
            panic!("an unknown resource is denied");
        };
        assert!(
            reason.contains("unknown to the owner resolver"),
            "the denial names the unknown resource: {reason}"
        );
        assert_eq!(runs, 0, "the handler never ran");
        assert!(seen.is_empty(), "the authorizer was never called");
        assert!(
            events
                .iter()
                .any(|event| event.kind == CommandAuditKind::Deny
                    && event.reason.contains("unknown to the owner resolver")),
            "the deny is audited: {events:?}"
        );
    }

    /// A failing resolver fails closed: transient, no Cedar call, no
    /// handler.
    #[tokio::test]
    async fn failing_resolver_fails_closed() {
        let (flow, seen, events, runs) = drive(Some(Arc::new(MapOwners {
            owners: None,
            fail: true,
        })))
        .await;
        let CommandFlow::Transient(bytes) = flow else {
            panic!("a failing resolver is transient");
        };
        let reply: crate::command::CommandReply<serde_json::Value> =
            serde_json::from_slice(&bytes).expect("the reply parses");
        let crate::command::CommandOutcome::Err(reason) = reply.outcome else {
            panic!("a failing resolver denies the delivery");
        };
        assert!(
            reason.contains("could not be resolved"),
            "the failure names the resolver: {reason}"
        );
        assert_eq!(runs, 0, "the handler never ran");
        assert!(seen.is_empty(), "the authorizer was never called");
        assert!(
            events
                .iter()
                .any(|event| event.kind == CommandAuditKind::Deny
                    && event.reason.contains("could not be resolved")),
            "the transient failure is audited: {events:?}"
        );
    }

    /// Contracts that do not gate on ownership never touch the resolver —
    /// even a failing one.
    #[tokio::test]
    async fn non_owner_contracts_never_call_the_resolver() {
        let (flow, seen, _events, runs) = drive_with(
            registry(),
            "env",
            Some(Arc::new(MapOwners {
                owners: None,
                fail: true,
            })),
        )
        .await;
        assert!(
            matches!(flow, CommandFlow::Final(_)),
            "a non-owner contract decides without the resolver"
        );
        assert_eq!(runs, 1, "the handler ran");
        assert_eq!(seen, vec![None], "no attributes on a non-owner contract");
    }

    // -----------------------------------------------------------------
    // The command lifecycle line: one line per command, whatever its
    // terminal path. Captured through a scoped JSON subscriber; the global
    // one is never installed, so the suites stay independent.
    // -----------------------------------------------------------------

    /// Appends every emitted byte to a shared buffer.
    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        /// The captured output, parsed as one JSON object per line.
        fn lines(&self) -> Vec<serde_json::Value> {
            let buffer = self.0.lock().expect("capture buffer is never poisoned");
            let text = std::str::from_utf8(&buffer).expect("log output is UTF-8");
            text.lines()
                .map(|line| serde_json::from_str(line).expect("each line is one JSON object"))
                .collect()
        }
    }

    /// One writer handed out by [`CaptureWriter`] per emission.
    struct CaptureGuard<'a>(&'a Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureGuard<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut buffer = self.0.lock().expect("capture buffer is never poisoned");
            buffer.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureGuard<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureGuard(&self.0)
        }
    }

    /// Runs `run` under a thread-local JSON subscriber and returns its result
    /// with the captured lines. Scoped on purpose: the global subscriber is
    /// never installed.
    fn captured<T>(run: impl FnOnce() -> T) -> (T, Vec<serde_json::Value>) {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(writer.clone()),
        );
        let dispatch = tracing::Dispatch::new(subscriber);
        let value = tracing::dispatcher::with_default(&dispatch, run);
        (value, writer.lines())
    }

    /// Drives one pipeline to completion on a current-thread runtime: the
    /// scoped subscriber's dispatch is thread-local, so the pipeline must run
    /// on the thread that entered it.
    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a current-thread runtime")
            .block_on(future)
    }

    /// The field names of one captured line, sorted — the line's shape.
    fn field_names(line: &serde_json::Value) -> Vec<String> {
        let mut names: Vec<String> = line["fields"]
            .as_object()
            .expect("the line carries fields")
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// An executed command emits exactly one info line, carrying its identity,
    /// the effective principal and the elapsed time — and no proof or token:
    /// the field set is pinned, so a stray field fails the test.
    #[test]
    fn the_executed_command_emits_one_info_line() {
        let ((flow, _seen, _events, runs), lines) = captured(|| {
            block_on(drive(Some(Arc::new(MapOwners {
                owners: Some(vec![Uuid::now_v7()]),
                fail: false,
            }))))
        });
        assert!(matches!(flow, CommandFlow::Final(_)));
        assert_eq!(runs, 1, "the handler ran");
        assert_eq!(lines.len(), 1, "one line per command: {lines:?}");
        let line = &lines[0];
        assert_eq!(line["level"], "INFO");
        let fields = &line["fields"];
        assert_eq!(fields["message"], "the command was executed");
        assert_eq!(
            field_names(line),
            vec![
                "action",
                "command_id",
                "duration_ms",
                "message",
                "principal",
                "subject"
            ],
            "the executed line's fields are exactly these"
        );
        assert_eq!(fields["action"], "sandbox.envown.exec");
        assert!(
            fields["subject"].as_str().is_some_and(|subject| {
                subject.starts_with("sandbox.v0.envown.") && subject.ends_with(".cmd.exec")
            }),
            "the subject is the one the command arrived on: {fields:?}"
        );
        assert!(
            fields["command_id"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .is_some_and(|id| id != Uuid::nil()),
            "the command id is the envelope's: {fields:?}"
        );
        assert!(
            fields["principal"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .is_some_and(|id| id != Uuid::nil()),
            "the effective principal is reported: {fields:?}"
        );
        assert!(
            fields["duration_ms"].as_f64().is_some_and(|ms| ms >= 0.0),
            "the elapsed time is a number: {fields:?}"
        );
    }

    /// A denial after the proof verified is a warn line naming the principal
    /// and the reason; it is not timed.
    #[test]
    fn the_denied_command_emits_one_warn_line() {
        let ((flow, _seen, _events, runs), lines) = captured(|| {
            block_on(drive(Some(Arc::new(MapOwners {
                owners: None,
                fail: false,
            }))))
        });
        assert!(matches!(flow, CommandFlow::Final(_)));
        assert_eq!(runs, 0, "the handler never ran");
        assert_eq!(lines.len(), 1, "one line per command: {lines:?}");
        let line = &lines[0];
        assert_eq!(line["level"], "WARN", "a denial is a security fact");
        let fields = &line["fields"];
        assert_eq!(fields["message"], "the command was denied");
        assert_eq!(
            field_names(line),
            vec![
                "action",
                "command_id",
                "message",
                "principal",
                "reason",
                "subject"
            ],
            "the denied line's fields are exactly these"
        );
        assert!(
            fields["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("unknown to the owner resolver")),
            "the reason is the decision's: {fields:?}"
        );
        assert!(
            fields["principal"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .is_some_and(|id| id != Uuid::nil()),
            "the principal is known once the proof verified: {fields:?}"
        );
        assert!(
            fields.get("duration_ms").is_none(),
            "a denial is not timed: {fields:?}"
        );
    }

    /// A denial raised before any proof verified carries no principal field —
    /// absent, never a placeholder — and names the guard's own action.
    #[test]
    fn a_denial_before_the_proof_carries_no_principal() {
        let guard = CommandGuard::new(
            registry(),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(RecordingAudit::default()),
            Arc::new(Unreachable),
            "test",
        );
        let mut headers = HeaderMap::new();
        headers.insert(PROOF_HEADER, "test-proof");
        let (flow, lines) = captured(|| {
            block_on(guard.process::<serde_json::Value, serde_json::Value, _, _>(
                "not-a-subject",
                Some(&headers),
                b"{}",
                &|_request| async { Ok(serde_json::json!({ "ok": true })) },
            ))
        });
        assert!(matches!(flow, CommandFlow::Final(_)));
        assert_eq!(lines.len(), 1, "one line per command: {lines:?}");
        let fields = &lines[0]["fields"];
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(fields["message"], "the command was denied");
        assert_eq!(fields["action"], "events.command.malformed");
        assert_eq!(
            fields["command_id"], "00000000-0000-0000-0000-000000000000",
            "the envelope never parsed, so there is no id"
        );
        assert!(
            fields.get("principal").is_none(),
            "no proof verified, so no principal: {fields:?}"
        );
    }

    /// A transient failure is a warn line with the reason and no principal
    /// obligation: the decision never got far enough to know one.
    #[test]
    fn the_transient_command_emits_one_warn_line() {
        let ((flow, _seen, _events, runs), lines) = captured(|| {
            block_on(drive(Some(Arc::new(MapOwners {
                owners: None,
                fail: true,
            }))))
        });
        assert!(matches!(flow, CommandFlow::Transient(_)));
        assert_eq!(runs, 0, "the handler never ran");
        assert_eq!(lines.len(), 1, "one line per command: {lines:?}");
        let line = &lines[0];
        assert_eq!(line["level"], "WARN");
        let fields = &line["fields"];
        assert_eq!(fields["message"], "the command failed transiently");
        assert_eq!(
            field_names(line),
            vec!["action", "command_id", "message", "reason", "subject"],
            "the transient line's fields are exactly these"
        );
        assert!(
            fields["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("could not be resolved")),
            "the reason names the failing source: {fields:?}"
        );
    }

    /// A replay is logged once, from the one funnel both replay paths share,
    /// and names the replay's own action — the label its audit event carries.
    #[test]
    fn the_replayed_command_emits_one_info_line() {
        let subject = Subject::parse("sandbox.v0.env.abc.cmd.exec").expect("the subject parses");
        let command_id = Uuid::now_v7();
        let claims = PublisherClaims {
            subject: Uuid::now_v7(),
            kind: PublisherKind::Machine,
            scopes: Vec::new(),
            on_behalf_of: None,
            audience: Some(subject.to_string()),
            payload_hash: None,
            token_id: Uuid::now_v7(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(30),
        };
        let guard = CommandGuard::new(
            registry(),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(Unreachable),
            Arc::new(RecordingAudit::default()),
            Arc::new(Unreachable),
            "test",
        );
        let ((), lines) = captured(|| block_on(guard.audit_replay(&claims, &subject, command_id)));
        assert_eq!(lines.len(), 1, "one line per replay: {lines:?}");
        let line = &lines[0];
        assert_eq!(line["level"], "INFO");
        let fields = &line["fields"];
        assert_eq!(fields["message"], "the command was replayed");
        assert_eq!(
            field_names(line),
            vec!["action", "command_id", "message", "subject"],
            "the replayed line's fields are exactly these"
        );
        assert_eq!(fields["action"], "events.command.replay");
        assert_eq!(fields["subject"], "sandbox.v0.env.abc.cmd.exec");
        assert_eq!(fields["command_id"], command_id.to_string());
    }
}
