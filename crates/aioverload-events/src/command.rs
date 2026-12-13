//! Guarded commands on resource-scoped subjects (ADR-0016).
//!
//! A command is a request one service makes of another over the bus: create
//! this environment, exec in it, stop that run. Commands are not facts — they
//! demand a guarded decision before anything executes, so they get their own
//! namespace, their own contracts and their own proof of who published them:
//!
//! - **Subjects** are resource-scoped: `<domain>.v0.<kind>.<resource_id>.cmd.<verb>`
//!   (e.g. `sandbox.v0.env.01933….cmd.exec`). The resource id rides the
//!   subject, so credentials can confine a publisher to one resource subtree
//!   and the consumer learns which resource the command targets without
//!   trusting the payload. The `.cmd.` infix separates the guarded command
//!   namespace from facts: credentials allow `….cmd.>` without touching event
//!   subjects, and command streams select `sandbox.v0.env.*.cmd.>` per kind.
//! - **Contracts** declare, per command, the Cedar action, the resource kind
//!   and the `who` — the same action/resource/who vocabulary the HTTP guard
//!   enforces, versioned with the subject. A command on a subject with no
//!   declared contract is denied before anything runs.
//! - **Publisher identity is proven, never asserted.** The transport attaches
//!   no publisher identity to a message, and a `principal_id` in the payload
//!   is a claim anyone can write. Every command therefore carries
//!   [`PROOF_HEADER`]: a short-lived (≤ 60 s) PASETO proof minted by IAM,
//!   bound to the exact subject (the `aud` claim) and to the sha256 of the
//!   exact payload bytes (the `payload_hash` claim). The consumer verifies it
//!   with IAM's public key alone — see [`crate::command_guard`].
//!
//! # Publishing
//!
//! [`EventBus::publish_command`] is the durable path: it serializes the
//! envelope, hashes the exact bytes, asks IAM for a proof through the
//! [`ProofMinter`] port, and publishes with the proof header and
//! `Nats-Msg-Id` set to the envelope id, so the stream deduplicates transport
//! retries (a bounded shortcut — the authoritative idempotence lives in the
//! consuming service's store, see [`crate::command_guard`]).
//! [`EventBus::request_command`] is the synchronous exception: core NATS
//! request-reply where an accept/reject answer is needed now.
//!
//! # Responses — two patterns, no third
//!
//! - **Request-reply** (`request_command`): the response travels on the
//!   request's `_INBOX.…` reply subject as a [`CommandReply`] whose
//!   `command_id` is the command envelope id — the correlation id. `_INBOX.>`
//!   is an *unguessable capability, not a confidentiality boundary*: scoped
//!   credentials must allow subscribing to it (replies and JetStream
//!   acknowledgements both return on inbox subjects), and anything that
//!   learns an inbox subject can read what is sent to it, so responses carry
//!   no secrets beyond what the command's audience may see.
//! - **Correlated lifecycle events** (durable commands): the outcome of a
//!   JetStream command is the ordinary lifecycle event
//!   (`sandbox.v0.env.destroyed`) with `correlation_id` set to the command
//!   envelope id and `causation_id` filled — the envelope already carries
//!   both. Services must not invent ad hoc request-reply exchanges over
//!   durable command streams.
//!
//! # Streams and queue groups
//!
//! Commands ride **WorkQueue**-retention streams (one per domain, e.g.
//! `SANDBOX_CMD` capturing `sandbox.v0.env.*.cmd.>`): a command is removed
//! once its single consumer group acknowledges it — WorkQueue is what makes
//! one command execute once. Facts ride **Limits**-retention streams, kept
//! for replay; the two never share a stream, so command consumption never
//! competes with event replay. Every instance of the owning service joins
//! the **same** queue group on a command subject (a core queue group, or the
//! same JetStream durable name): each command is then processed by exactly
//! one instance. A second, distinct group on the subject would process every
//! command twice — groups are for events, never for commands.
//!
//! # The proof is a credential
//!
//! The header value is a bearer token until expiry: it is never logged,
//! never placed in spans or traces, never persisted, and never copied into
//! event payloads or artifacts. It authenticates the publishing *service*
//! principal — never the end user; end-user attribution travels in the
//! envelope's correlation/causation ids and, for agents, in the verified
//! ADR-0012 delegation chain. Verification rides the consumer's wall clock,
//! so host clock skew must stay negligible against the proof TTL.

use std::fmt;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use crate::SharedResult;
use crate::bus::EventBus;
use crate::events::EventEnvelope;
use crate::stream::PublishAck;
use crate::subject::{Subject, Version};

/// The NATS header carrying the publisher proof: a short-lived IAM token
/// bound to the exact command subject and the exact payload bytes.
pub const PROOF_HEADER: &str = "x-aioverload-publisher-proof";

/// A boxed future, the async-trait pattern without the dependency — the same
/// shape IAM's ports use, so adapters stay one-liners.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Builds a command subject: `<domain>.v<version>.<kind>.<resource_id>.cmd.<verb>`.
///
/// # Errors
///
/// Returns an error when a segment is empty or uses characters outside
/// `[a-z0-9_-]` (the [`Subject`] rules — UUIDs, with their hyphens, are valid
/// resource ids).
///
/// # Examples
///
/// ```
/// # use aioverload_events::command::command_subject;
/// # use aioverload_events::subject::Version;
/// let subject = command_subject("sandbox", Version::V0, "env", "01933b7e-0000-7000-8000-000000000000", "exec")?;
/// assert_eq!(
///     subject.to_string(),
///     "sandbox.v0.env.01933b7e-0000-7000-8000-000000000000.cmd.exec"
/// );
/// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// ```
pub fn command_subject(
    domain: impl AsRef<str>,
    version: Version,
    kind: impl AsRef<str>,
    resource_id: impl AsRef<str>,
    verb: impl AsRef<str>,
) -> SharedResult<Subject> {
    Subject::new(
        domain,
        version,
        format!(
            "{}.{}.cmd.{}",
            kind.as_ref(),
            resource_id.as_ref(),
            verb.as_ref()
        ),
    )
}

/// Builds a connector command subject:
/// `<domain>.v<version>.<kind>.<connector>.<resource_id>.cmd.<verb>` — the
/// connector-segment form of [`command_subject`] (ADR-0022 §6, ADR-0023 §4):
/// a domain whose commands are executed by per-connector consumers scopes
/// each connector to its own exact subject subtree, so streams, durables and
/// transport ACLs can be exact per service.
///
/// # Errors
///
/// Returns an error when a segment is empty or uses characters outside
/// `[a-z0-9_-]` (the [`Subject`] rules).
///
/// # Examples
///
/// ```
/// # use aioverload_events::command::connector_command_subject;
/// # use aioverload_events::subject::Version;
/// let subject = connector_command_subject("workflows", Version::V0, "action", "github", "01933b7e-0000-7000-8000-000000000000", "invoke")?;
/// assert_eq!(
///     subject.to_string(),
///     "workflows.v0.action.github.01933b7e-0000-7000-8000-000000000000.cmd.invoke"
/// );
/// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
/// ```
pub fn connector_command_subject(
    domain: impl AsRef<str>,
    version: Version,
    kind: impl AsRef<str>,
    connector: impl AsRef<str>,
    resource_id: impl AsRef<str>,
    verb: impl AsRef<str>,
) -> SharedResult<Subject> {
    Subject::new(
        domain,
        version,
        format!(
            "{}.{}.{}.cmd.{}",
            kind.as_ref(),
            connector.as_ref(),
            resource_id.as_ref(),
            verb.as_ref()
        ),
    )
}

/// The parsed parts of a command subject: the kind, the optional connector
/// segment, the resource id and the verb of
/// `<domain>.v0.<kind>.[<connector>.]<resource_id>.cmd.<verb>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSubjectParts {
    /// The resource kind segment, e.g. `env`.
    pub kind: String,
    /// The connector segment of the connector form
    /// ([`connector_command_subject`]), e.g. `github`; `None` for the plain
    /// form.
    pub connector: Option<String>,
    /// The resource id segment, e.g. an environment UUID.
    pub resource_id: String,
    /// The verb segment, e.g. `exec`.
    pub verb: String,
}

/// Parses a subject as a command subject, in either the plain form
/// (`<kind>.<resource_id>.cmd.<verb>`) or the connector form
/// (`<kind>.<connector>.<resource_id>.cmd.<verb>`). Returns `None` for
/// anything else — plain event subjects (`sandbox.v0.env.created`) and
/// malformed commands are not commands.
#[must_use]
pub fn parse_command_subject(subject: &Subject) -> Option<CommandSubjectParts> {
    let segments: Vec<&str> = subject.event().split('.').collect();
    let (kind, connector, resource_id, cmd, verb) = match segments.as_slice() {
        [kind, resource_id, cmd, verb] => (kind, None, resource_id, cmd, verb),
        [kind, connector, resource_id, cmd, verb] => {
            (kind, Some(connector), resource_id, cmd, verb)
        }
        _ => return None,
    };
    if *cmd != "cmd" {
        return None;
    }
    Some(CommandSubjectParts {
        kind: (*kind).to_string(),
        connector: connector.map(|connector| (*connector).to_string()),
        resource_id: (*resource_id).to_string(),
        verb: (*verb).to_string(),
    })
}

/// The lowercase hex sha256 of the exact payload bytes — the `payload_hash`
/// binding of a command proof. The consumer recomputes it over the received
/// bytes, so a proof never transfers to another payload.
#[must_use]
pub fn payload_hash(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex
}

/// Whether a `who` flag is false — the additive vocabulary terms serialize
/// only when a contract declares them, so the committed `commands.json`
/// artifacts stay byte-identical until a route actually uses the arm.
fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Who a command is for, as the authorization decision consumes it — the
/// command twin of the HTTP `Who`: the roles that grant access (any of them
/// suffices), and whether the resource's owners or members may act. An
/// empty `who` means any verified publisher may send the command — the
/// transport ACL and the proof already confine and authenticate the
/// publisher.
///
/// Roles are resolved by the publisher's identity provider at decision time
/// through [`HumanRoleSource`] (for direct human publishers); they never
/// ride the proof itself, and they are never delegated — a delegated agent
/// always evaluates without roles. Owners and members are resolved fresh at decision time by the owning service's
/// [`OwnerResolver`], never from client input; a delegated agent evaluates
/// on behalf of its delegator, so the owner compared is the delegator
/// (ADR-0012).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandWho {
    /// Roles that grant access; any of them suffices.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether the resource owners may act: the principals the owning
    /// service's [`OwnerResolver`] names as the resource's owners, e.g. an
    /// environment's creator. Never derived from client input.
    #[serde(default)]
    pub owner: bool,
    /// Whether the resource members may act: the principals the owning
    /// service's [`OwnerResolver`] names as the resource's members beside
    /// its owners, e.g. a project's members. Never derived from client
    /// input; an absent member set can only deny (ADR-0029).
    #[serde(default, skip_serializing_if = "is_false")]
    pub members: bool,
}

/// The action/resource/who contract of one command, versioned with its
/// subject: the data the guard resolves a received subject against, and the
/// data the platform's policy generator turns into Cedar actions and
/// baseline policies — one vocabulary for routes and commands alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandContract {
    /// The subject domain, e.g. `sandbox`.
    pub domain: String,
    /// The subject version segment — the contract is versioned with the
    /// subject it guards.
    pub version: Version,
    /// The subject kind segment, e.g. `env`.
    pub kind: String,
    /// The subject connector segment of the connector form
    /// ([`connector_command_subject`]), e.g. `github`; `None` matches the
    /// plain form only, `Some` the connector form with exactly that
    /// connector — per-connector contracts stay exact (ADR-0022 §6).
    pub connector: Option<String>,
    /// The subject verb segment, e.g. `exec`.
    pub verb: String,
    /// The action id the decision evaluates, e.g. `sandbox.env.exec`.
    pub action: String,
    /// The Cedar entity type of the command's target, e.g. `Environment`;
    /// the entity id is the resource id from the subject.
    pub resource_kind: String,
    /// Who the command is for.
    pub who: CommandWho,
}

impl CommandContract {
    /// The subject filter matching every resource of this command:
    /// `<domain>.v<version>.<kind>.[<connector>.]*.cmd.<verb>`.
    ///
    /// # Errors
    ///
    /// Returns an error when the contract's segments do not form a valid
    /// filter — a construction-time bug, caught by [`CommandRegistry::new`].
    pub fn filter(&self) -> SharedResult<crate::subject::SubjectFilter> {
        let event = match &self.connector {
            Some(connector) => format!("{}.{}.*.cmd.{}", self.kind, connector, self.verb),
            None => format!("{}.*.cmd.{}", self.kind, self.verb),
        };
        crate::subject::SubjectFilter::new(format!("{}.{}.{event}", self.domain, self.version))
    }
}

/// A command the registry resolved from a concrete subject: the matched
/// contract plus the resource id the subject carried.
#[derive(Debug)]
pub struct ResolvedCommand<'a> {
    /// The matched contract.
    pub contract: &'a CommandContract,
    /// The resource id from the subject — the Cedar resource id of the
    /// decision, never a payload value.
    pub resource_id: String,
}

/// The registry of declared command contracts, resolved by subject. A
/// command on a subject no contract declares is denied before anything runs
/// — deny by default, exactly like an undeclared HTTP route.
#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    contracts: Vec<CommandContract>,
}

impl CommandRegistry {
    /// Builds a registry, validating every contract up front: segments must
    /// form a valid subject filter, action and resource kind must be non-empty,
    /// and no two contracts may claim the same command subject.
    ///
    /// # Errors
    ///
    /// Returns an error on the first malformed or duplicated contract — a
    /// boot-time mistake, surfaced before the first command arrives.
    pub fn new(contracts: Vec<CommandContract>) -> SharedResult<Self> {
        let mut seen = std::collections::HashSet::new();
        for contract in &contracts {
            if contract.action.is_empty() || contract.resource_kind.is_empty() {
                return Err(format!(
                    "the command contract {}.{}.{}.{} declares an empty action or resource kind",
                    contract.domain, contract.kind, contract.version, contract.verb
                )
                .into());
            }
            // Validates the charset of every segment (a probe resource id
            // stands in for the wildcard the registry matches).
            match &contract.connector {
                Some(connector) => connector_command_subject(
                    &contract.domain,
                    contract.version,
                    &contract.kind,
                    connector,
                    "resource",
                    &contract.verb,
                )?,
                None => command_subject(
                    &contract.domain,
                    contract.version,
                    &contract.kind,
                    "resource",
                    &contract.verb,
                )?,
            };
            let key = format!(
                "{}.{}.{}.{}.{}",
                contract.domain,
                contract.version,
                contract.kind,
                contract.connector.as_deref().unwrap_or(""),
                contract.verb
            );
            if !seen.insert(key.clone()) {
                return Err(format!("the command contract `{key}` is declared twice").into());
            }
        }
        Ok(CommandRegistry { contracts })
    }

    /// Every declared contract, in declaration order.
    #[must_use]
    pub fn contracts(&self) -> &[CommandContract] {
        &self.contracts
    }

    /// Resolves a concrete subject to its contract and resource id; `None`
    /// when the subject is not a command or no contract declares it. The
    /// connector segment must match exactly: a plain contract never resolves
    /// a connector subject and vice versa.
    #[must_use]
    pub fn resolve(&self, subject: &Subject) -> Option<ResolvedCommand<'_>> {
        let parts = parse_command_subject(subject)?;
        self.contracts
            .iter()
            .find(|contract| {
                contract.domain == subject.domain()
                    && contract.version == subject.version()
                    && contract.kind == parts.kind
                    && contract.connector == parts.connector
                    && contract.verb == parts.verb
            })
            .map(|contract| ResolvedCommand {
                contract,
                resource_id: parts.resource_id,
            })
    }
}

/// The kind of a publisher principal: human, machine or agent — the same
/// three identity kinds the platform's tokens carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublisherKind {
    /// A human principal.
    Human,
    /// A machine principal (a service).
    Machine,
    /// An agent principal, always acting through a delegation.
    Agent,
}

impl fmt::Display for PublisherKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublisherKind::Human => f.write_str("human"),
            PublisherKind::Machine => f.write_str("machine"),
            PublisherKind::Agent => f.write_str("agent"),
        }
    }
}

/// The on-behalf-of actor of a delegated publisher: the delegator the agent
/// acts for, and the delegation record the chain was verified against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationActor {
    /// The delegator principal id.
    pub id: Uuid,
    /// The delegator kind.
    pub kind: PublisherKind,
    /// The delegation record id, when the token named one.
    pub delegation_id: Option<Uuid>,
}

/// The verified claims of a publisher proof, as the [`ProofVerifier`] port
/// returns them: the identity the signature proved, plus the bindings the
/// guard checks against the received message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherClaims {
    /// The publisher principal id — the only publisher identity the guard
    /// trusts.
    pub subject: Uuid,
    /// The publisher kind.
    pub kind: PublisherKind,
    /// The scopes the proof grants.
    pub scopes: Vec<String>,
    /// The on-behalf-of actor, present for agent proofs.
    pub on_behalf_of: Option<DelegationActor>,
    /// The exact command subject the proof is bound to; the guard requires
    /// it to equal the subject the message arrived on. `None` means the
    /// token is an ordinary token, not a command proof — a denial.
    pub audience: Option<String>,
    /// The lowercase hex sha256 of the exact payload bytes the proof is
    /// bound to; the guard recomputes it over the received bytes. `None`
    /// means the token is not a command proof — a denial.
    pub payload_hash: Option<String>,
    /// The unique proof id (the `jti` claim) — the replay-cache key.
    pub token_id: Uuid,
    /// When the proof expires.
    pub expires_at: DateTime<Utc>,
}

/// A delegation record, as the [`DelegationSource`] port returns it for the
/// ADR-0012 chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandDelegation {
    /// The delegation id.
    pub id: Uuid,
    /// The agent the delegation was minted for.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The delegation's effective scopes: its grants narrowed to the
    /// delegator's *current* scopes (F3) — what the delegation grants now;
    /// a scope the delegator no longer holds never appears here, so the
    /// proof-subset check fails closed on the narrowed set. A v0 delegator
    /// is a human or a machine (ADR-0030); a legacy row whose delegator is
    /// an agent reads as the empty set, fail closed.
    pub scopes: Vec<String>,
    /// When the delegation expires.
    pub expires_at: DateTime<Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
}

/// The principal a command decision evaluates — the output of the guard's
/// identity pipeline, never of a payload field:
///
/// - a direct publisher evaluates as itself, with the proof's scopes; a
///   direct **human** publisher's roles are loaded fresh at decision time
///   through the [`HumanRoleSource`] port (never from the proof);
/// - a chain-verified agent evaluates **on behalf of its delegator**
///   (ADR-0012): the delegator is the principal, its **roles are stripped**
///   (roles are never delegated — no chain escalates to admin) and the
///   delegation's fresh scopes ride the principal.
///
/// The acting agent's identity is never lost: the audit event names the
/// proof's subject as the principal and the delegator as the actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePrincipal {
    /// The principal the decision anchors on (the delegator for a verified
    /// chain, else the publisher itself).
    pub id: Uuid,
    /// The principal kind.
    pub kind: PublisherKind,
    /// Roles the decision may use — loaded fresh from IAM for a direct
    /// human publisher when a [`HumanRoleSource`] is registered; always
    /// empty for machine proofs and delegated agents.
    pub roles: Vec<String>,
    /// The scopes the decision may use (the delegation's fresh scopes for a
    /// verified chain).
    pub scopes: Vec<String>,
    /// The verified on-behalf-of chain, when the publisher is an agent.
    pub on_behalf_of: Option<DelegationActor>,
}

/// The tagged outcome of a handled command — the same `{"Ok": …}` /
/// `{"Err": "…"}` shape the platform's request-reply wire uses, so a caller
/// always tells an application error apart from a transport failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CommandOutcome<T> {
    /// The handler succeeded; carries the response value.
    Ok(T),
    /// The command was denied or the handler failed; carries the reason.
    Err(String),
}

/// The response to a command, on the request's `_INBOX` reply subject.
/// `command_id` is the command envelope id — the correlation id ADR-0016
/// pins; a caller matches the response to its command by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(
    description = "The response to a guarded command: the command envelope id it correlates to, and the tagged outcome."
)]
pub struct CommandReply<T> {
    /// The id of the command envelope this responds to.
    pub command_id: Uuid,
    /// The tagged outcome.
    pub outcome: CommandOutcome<T>,
}

impl<T> CommandReply<T> {
    /// A successful reply to the command `command_id`.
    #[must_use]
    pub fn ok(command_id: Uuid, value: T) -> Self {
        CommandReply {
            command_id,
            outcome: CommandOutcome::Ok(value),
        }
    }

    /// A failed reply to the command `command_id`.
    #[must_use]
    pub fn err(command_id: Uuid, reason: impl Into<String>) -> Self {
        CommandReply {
            command_id,
            outcome: CommandOutcome::Err(reason.into()),
        }
    }
}

/// Mints publisher proofs — the publish-side port to IAM. The production
/// implementation calls IAM's `POST /v0/command-proofs` with the publisher's
/// own credential; IAM binds the proof to the authenticated caller (never to
/// another principal), to the exact subject and to the exact payload hash,
/// for at most sixty seconds.
pub trait ProofMinter: Send + Sync {
    /// Mints a proof for `subject` over the payload whose lowercase hex
    /// sha256 is `payload_hash`, and returns the token.
    ///
    /// The returned token is a credential until expiry: the guard and the
    /// caller never log or persist it.
    ///
    /// # Errors
    ///
    /// Returns an error when IAM refuses or cannot be reached; the publish
    /// fails before anything is sent.
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>>;
}

/// Verifies publisher proofs — the consumer-side port to IAM's public-key
/// verifier. The production implementation wraps IAM's `TokenVerifier`
/// (public-key-only PASETO verification, so issuer and consumer verify
/// identically by construction) and maps its claims; signature and expiry
/// failures are errors there, and every error is a denial here.
pub trait ProofVerifier: Send + Sync {
    /// Verifies the proof token and returns its claims.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof fails verification (malformed, wrong
    /// key, tampered, expired). The error never contains the token.
    fn verify<'a>(&'a self, proof: &'a str) -> BoxFuture<'a, SharedResult<PublisherClaims>>;
}

/// Loads delegation records for the ADR-0012 chain verification — the
/// consumer-side port to IAM's introspection
/// (`GET /v0/delegations/{id}`), read per command so the read is authorized
/// and audited like any other.
///
/// The recommended production wiring presents the *service's own* IAM
/// credential, not the publisher's proof: IAM's parties-only gate (the
/// delegator, the agent, or an org admin may read a delegation) can preempt
/// the chain — a broken chain presented with the publisher's own credential
/// is refused with a `403` before the record is even loaded, which the guard
/// surfaces as a source error (still fail closed: the command is not
/// executed, and a durable delivery is negatively acknowledged), while a
/// service credential lets the read succeed so the guard's own chain checks
/// name the actual break. A source may still present the `proof` when the
/// deployment gives the service no credential of its own.
pub trait DelegationSource: Send + Sync {
    /// Loads the delegation record `delegation_id`. `proof` is the verified
    /// publisher proof, available as the read credential; the recommended
    /// wiring presents the service's own credential instead (see the trait
    /// documentation).
    ///
    /// `Ok(None)` means the id matches no delegation.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot answer; the guard fails
    /// closed (the command is not executed, and a durable delivery is
    /// negatively acknowledged for redelivery).
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        proof: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<CommandDelegation>>>;
}

/// Loads a direct human publisher's fresh administrative roles at decision
/// time — the consumer-side port to IAM's existing `GET /v0/principals/{id}`
/// self-read (`org-admin` or self). The verified command proof itself is
/// presented as the read credential: `iam-server`'s HTTP guard verifies its
/// signature and expiry and admits the `self_resource` read, so roles never
/// ride the proof (ADR-0016) and a role revocation or disable bites on the
/// very next command.
///
/// Only invoked for direct human publishers (`PublisherKind::Human` with no
/// on-behalf-of chain): machine proofs and delegated agents never carry
/// roles and never trigger this read.
pub trait HumanRoleSource: Send + Sync {
    /// Loads the fresh roles of `principal_id`, or `Ok(None)` when the
    /// principal is unknown or disabled (both deny).
    ///
    /// # Errors
    ///
    /// Returns an error when IAM cannot answer or refuses the read; the
    /// guard fails closed (transient, never executing the handler).
    fn roles<'a>(
        &'a self,
        principal_id: Uuid,
        proof: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<Vec<String>>>>;
}

/// The attributes of a command's target resource, as the owning service
/// resolved them at decision time — the command twin of IAM's
/// `ResourceAttributes`: the owners with intrinsic access, and the
/// members the owning service granted access beside them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerAttributes {
    /// The principal ids that own the resource.
    pub owner: Vec<Uuid>,
    /// The principal ids the owning service names as the resource's
    /// members beside its owners — empty until the owning service grows
    /// its member resolution, and an empty set can only deny.
    pub members: Vec<Uuid>,
}

/// Resolves the attributes of a command's target resource — the owners and
/// the members — fresh at decision time: the consumer-side port to the
/// owning service's own data (its environment store, its run registry),
/// never to client input. The production implementation mirrors IAM's
/// `AttributeResolver` over the service's store; the guard calls it per
/// decision on `who.owner` and `who.members` contracts, so ownership and
/// membership changes bite on the very next command.
pub trait OwnerResolver: Send + Sync {
    /// Resolves the attributes of the resource `kind`/`id` (the contract's
    /// resource kind and the subject's resource id).
    ///
    /// `Ok(None)` means the resource is unknown to the owning service.
    ///
    /// # Errors
    ///
    /// Returns an error when the owning data cannot answer; the guard fails
    /// closed (the command is not executed, and a durable delivery is
    /// negatively acknowledged for redelivery).
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<OwnerAttributes>>>;
}

/// Everything a command authorization needs: the effective principal, the
/// contract's action, the resource from the subject, and the concrete
/// subject — the command twin of the HTTP guard's decision inputs.
#[derive(Debug)]
pub struct CommandDecision<'a> {
    /// The effective principal (the delegator for a verified chain).
    pub principal: &'a EffectivePrincipal,
    /// The contract's action id, e.g. `sandbox.env.exec`.
    pub action: &'a str,
    /// The contract's Cedar resource kind, e.g. `Environment`.
    pub resource_kind: &'a str,
    /// The resource id from the subject.
    pub resource_id: &'a str,
    /// The concrete command subject.
    pub subject: &'a Subject,
    /// The attributes the [`OwnerResolver`] produced for this decision —
    /// the owners and the members — on `who.owner` and `who.members`
    /// contracts with a resolver registered; `None` otherwise — and a
    /// Cedar `resource.owner` / `resource.members` clause over an absent
    /// attribute fails closed, so neither arm can ever fire without them.
    pub attributes: Option<&'a OwnerAttributes>,
}

/// The outcome of a command authorization: the decision plus why, for the
/// audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandAuthorization {
    /// Whether the command is allowed.
    pub allowed: bool,
    /// Why the decision fell the way it did (the satisfying or denying
    /// policies, for a Cedar engine).
    pub reason: String,
}

/// Evaluates the Cedar decision over the command contract — the consumer
/// side port to the platform authorizer. The production implementation
/// composes IAM's `Authorizer` over the policies generated from the same
/// contracts the registry resolves, so routes and commands share one
/// vocabulary. Every error is a denial.
pub trait CommandAuthorizer: Send + Sync {
    /// Authorizes one resolved command.
    ///
    /// # Errors
    ///
    /// Returns an error when the engine cannot decide; the guard fails
    /// closed.
    fn authorize<'a>(
        &'a self,
        decision: &'a CommandDecision<'a>,
    ) -> BoxFuture<'a, SharedResult<CommandAuthorization>>;
}

/// The kind of a command audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandAuditKind {
    /// The guard allowed the command (including an idempotent replay, whose
    /// reason says so).
    Allow,
    /// The guard denied the command.
    Deny,
}

/// One audited command decision. The `principal_id` is always the verified
/// proof subject — attribution never follows the on-behalf-of substitution;
/// the delegator and the delegation ride `actor_id` / `delegation_id`. The
/// proof itself is never part of an audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandAuditEvent {
    /// Allow or deny.
    pub kind: CommandAuditKind,
    /// The verified publisher (the proof's subject), when known.
    pub principal_id: Option<Uuid>,
    /// The delegator, for a delegated publisher.
    pub actor_id: Option<Uuid>,
    /// The delegation record, for a delegated publisher.
    pub delegation_id: Option<Uuid>,
    /// The action that was attempted.
    pub action: String,
    /// The resource the action targeted, as `Type::id`.
    pub resource: String,
    /// Why the decision fell the way it did.
    pub reason: String,
    /// The concrete subject the command arrived on.
    pub subject: String,
    /// The command envelope id, when the envelope parsed.
    pub command_id: Option<Uuid>,
    /// The guarding service.
    pub source: String,
}

impl CommandAuditEvent {
    /// A fresh event of the given kind, attributed to `source`.
    #[must_use]
    pub fn new(kind: CommandAuditKind, source: impl Into<String>) -> Self {
        CommandAuditEvent {
            kind,
            principal_id: None,
            actor_id: None,
            delegation_id: None,
            action: String::new(),
            resource: String::new(),
            reason: String::new(),
            subject: String::new(),
            command_id: None,
            source: source.into(),
        }
    }

    /// Sets the verified publisher.
    #[must_use]
    pub fn for_principal(mut self, principal_id: Uuid) -> Self {
        self.principal_id = Some(principal_id);
        self
    }

    /// Sets the action.
    #[must_use]
    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = action.into();
        self
    }

    /// Sets the resource, as `Type::id`.
    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = resource.into();
        self
    }

    /// Sets the reason.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    /// Sets the concrete subject.
    #[must_use]
    pub fn on_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// Sets the command envelope id.
    #[must_use]
    pub fn for_command(mut self, command_id: Uuid) -> Self {
        self.command_id = Some(command_id);
        self
    }
}

/// Where command decisions are audited — the same fail-closed contract the
/// HTTP guard honors: an allow whose audit fails is withdrawn. The
/// production implementation publishes on `iam.v0.audit.*` through IAM's
/// audit publisher, so command decisions land on the platform's single
/// queryable trail.
pub trait CommandAuditSink: Send + Sync {
    /// Records one audit event.
    ///
    /// # Errors
    ///
    /// Returns an error when the event cannot be recorded; the guard treats
    /// an allow it cannot audit as withdrawn and never runs the handler.
    fn audit<'a>(&'a self, event: &'a CommandAuditEvent) -> BoxFuture<'a, SharedResult<()>>;
}

/// The idempotence verdict for one command delivery: whether the handler
/// runs, replays a recorded outcome, or waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandBegin {
    /// First delivery: the store reserved the command id; the handler runs
    /// and its outcome is recorded through
    /// [`complete`](IdempotencyStore::complete).
    Fresh,
    /// The command already completed: the recorded outcome bytes, replayed
    /// without re-executing.
    Replay(Vec<u8>),
    /// The command is reserved but not completed (a concurrent delivery, or
    /// a crashed attempt inside its lease): the delivery is retried later.
    InProgress,
}

/// The idempotence store of the owning service — the only authority on
/// whether a command executes. JetStream is at-least-once and a captured
/// proof replays cryptographically within its TTL, so the store's decision
/// is what makes a command execute exactly once; the transport's
/// `Nats-Msg-Id` dedup and the guard's jti cache are bounded shortcuts,
/// never the mechanism.
///
/// The decision to execute and the recording of the outcome are one logical
/// store at the service — the guard never splits them across caches. Where
/// the service has a database, `begin`, the handler's state change and
/// `complete` belong in one transaction; the handler additionally stays
/// idempotent by command id (the final authority, ADR-0016), so a
/// re-execution after a crash between effect and record is safe. A
/// reservation left by a crash is reclaimed after the store's lease, and
/// the re-executed handler sees the same command id.
pub trait IdempotencyStore: Send + Sync {
    /// Atomically decides the fate of one delivery: `Fresh` reserves the
    /// command id (a pending record exists from here on), `Replay` returns
    /// the recorded outcome of a completed command, `InProgress` reports a
    /// live reservation.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot decide; the guard fails
    /// closed and never runs the handler.
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, SharedResult<CommandBegin>>;

    /// Records the outcome bytes of a command that began `Fresh`; later
    /// deliveries replay them. Called after the handler returned — with the
    /// service's own state change already durable, in the same transaction
    /// where the service has one.
    ///
    /// # Errors
    ///
    /// Returns an error when the outcome cannot be recorded; the guard
    /// surfaces the failure (the reservation stands, so a later delivery
    /// replays or safely re-executes through the handler's own idempotence).
    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, SharedResult<()>>;

    /// Publishes a durably recorded outcome on the command's correlated
    /// reply channel. [`crate::command_guard::CommandGuard`] calls this ONLY
    /// after `complete` persisted a fresh outcome or `begin` returned an
    /// already-durable `Replay` — never before the journal holds the reply,
    /// and never twice for one delivery. `subject` is the verified command
    /// subject of this delivery, so implementations can resolve the reply
    /// target from their committed journal row first and fall back to the
    /// subject's resource id for verbs that keep no command-journal row.
    ///
    /// Best-effort by contract: the journal stays the authority, so an
    /// implementation logs a failed publish rather than failing the command
    /// (a later redelivery replays the recorded reply).
    fn publish_recorded<'a>(
        &'a self,
        _command_id: Uuid,
        _subject: &'a crate::subject::Subject,
        _outcome: &'a [u8],
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

impl EventBus {
    /// Publishes a command durably: serializes the envelope, hashes the
    /// exact bytes, mints a proof through `minter`, and publishes with the
    /// [`PROOF_HEADER`] and `Nats-Msg-Id` set to the envelope id — the
    /// stream deduplicates a transport retry of the same envelope within its
    /// duplicate window (keep the window above the publisher's retry
    /// horizon; 15 minutes is the platform's starting point).
    ///
    /// The subject must be a command subject
    /// (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`); the command stream
    /// capturing it uses WorkQueue retention (see the [module
    /// documentation](self)). Correlation and causation ride the envelope:
    /// set them with [`EventEnvelope::with_correlation_id`] /
    /// [`EventEnvelope::next`] before publishing.
    ///
    /// # Errors
    ///
    /// Returns an error when the subject is not a command subject, the
    /// envelope cannot be serialized, the minter fails, or the server
    /// rejects the publish.
    pub async fn publish_command<T, M>(
        &self,
        subject: &Subject,
        envelope: &EventEnvelope<T>,
        minter: &M,
    ) -> SharedResult<PublishAck>
    where
        T: Serialize,
        M: ProofMinter + ?Sized,
    {
        if parse_command_subject(subject).is_none() {
            return Err(format!(
                "`{subject}` is not a command subject (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`)"
            )
            .into());
        }
        let payload = serde_json::to_vec(envelope)
            .map_err(|e| format!("failed to serialize the command for `{subject}`: {e}"))?;
        let hash = payload_hash(&payload);
        let proof = minter
            .mint(subject, &hash)
            .await
            .map_err(|e| format!("the publisher proof for `{subject}` could not be minted: {e}"))?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(PROOF_HEADER, proof.as_str());
        headers.insert(async_nats::header::NATS_MESSAGE_ID, envelope.id.to_string());
        let span = tracing::debug_span!(
            "events.command.publish",
            subject = %subject,
            command_id = %envelope.id,
        );
        async {
            self.jetstream()
                .publish_with_headers(subject, headers, payload)
                .await
        }
        .instrument(span)
        .await
    }

    /// Publishes a guarded, journaled command on its JetStream WorkQueue
    /// subject and awaits the correlated [`CommandReply`] on the service's
    /// reply subject (`<domain>.v0.<kind>.<id>.evt.reply`) within `bound`.
    ///
    /// The reply subscription is flushed before the publish so a fast
    /// consumer cannot answer before the subscription is registered. The
    /// JetStream publish acknowledgement proves durable acceptance; the
    /// reply proves the domain journal executed or replayed the command.
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription, proof mint, publish or wait
    /// fails, when the reply does not correlate, or when the handler
    /// answers `Err`.
    pub async fn publish_command_await_reply<Req, Res, M>(
        &self,
        subject: &Subject,
        reply_subject: &Subject,
        envelope: &EventEnvelope<Req>,
        minter: &M,
        bound: std::time::Duration,
    ) -> SharedResult<Res>
    where
        Req: Serialize,
        Res: DeserializeOwned,
        M: ProofMinter + ?Sized,
    {
        if parse_command_subject(subject).is_none() {
            return Err(format!(
                "`{subject}` is not a command subject (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`)"
            )
            .into());
        }
        use futures::FutureExt;
        use futures::StreamExt;
        let mut replies = self.client().subscribe(reply_subject.to_string()).await?;
        self.client().flush().await?;
        self.publish_command(subject, envelope, minter).await?;
        // One overall deadline across every unrelated message on the shared
        // reply subject: another command's reply never fails this wait or
        // restarts its clock.
        let mut deadline = std::pin::pin!(futures_timer::Delay::new(bound));
        loop {
            let message = match futures::future::select(
                replies.next().fuse(),
                deadline.as_mut().fuse(),
            )
            .await
            {
                futures::future::Either::Left((message, _)) => {
                    message.ok_or_else(|| "the reply subscription ended".to_string())?
                }
                futures::future::Either::Right(_) => {
                    return Err(format!(
                        "the command reply on `{reply_subject}` timed out within {}s",
                        bound.as_secs()
                    )
                    .into());
                }
            };
            let Ok(reply) = serde_json::from_slice::<EventEnvelope<CommandReply<serde_json::Value>>>(
                &message.payload,
            ) else {
                continue;
            };
            if reply.payload.command_id != envelope.id {
                continue;
            }
            return match reply.payload.outcome {
                CommandOutcome::Ok(value) => serde_json::from_value(value).map_err(|e| {
                    format!("the reply on `{reply_subject}` does not match the expected type: {e}")
                        .into()
                }),
                CommandOutcome::Err(reason) => {
                    Err(format!("the command on `{subject}` was refused: {reason}").into())
                }
            };
        }
    }

    /// Sends a command as a core NATS request-reply — the documented
    /// synchronous exception: the response returns on the request's
    /// `_INBOX` reply subject as a [`CommandReply`] whose `command_id` must
    /// equal the command envelope id (the correlation check).
    ///
    /// # Errors
    ///
    /// Returns an error when the subject is not a command subject, the
    /// minter fails, no responder answers within the bus request timeout,
    /// the responder reports a failure, or the reply does not correlate to
    /// the command.
    pub async fn request_command<Req, Res, M>(
        &self,
        subject: &Subject,
        envelope: &EventEnvelope<Req>,
        minter: &M,
    ) -> SharedResult<Res>
    where
        Req: Serialize,
        Res: DeserializeOwned,
        M: ProofMinter + ?Sized,
    {
        if parse_command_subject(subject).is_none() {
            return Err(format!(
                "`{subject}` is not a command subject (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`)"
            )
            .into());
        }
        let payload = serde_json::to_vec(envelope)
            .map_err(|e| format!("failed to serialize the command for `{subject}`: {e}"))?;
        let hash = payload_hash(&payload);
        let proof = minter
            .mint(subject, &hash)
            .await
            .map_err(|e| format!("the publisher proof for `{subject}` could not be minted: {e}"))?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(PROOF_HEADER, proof.as_str());
        let span = tracing::debug_span!(
            "events.command.request",
            subject = %subject,
            command_id = %envelope.id,
        );
        let reply = async {
            self.client()
                .request_with_headers(subject.to_string(), headers, payload.into())
                .await
        }
        .instrument(span)
        .await
        .map_err(|e| format!("the command request on `{subject}` failed: {e}"))?;
        let reply: CommandReply<Res> = serde_json::from_slice(&reply.payload)
            .map_err(|e| format!("the response on `{subject}` is not a command reply: {e}"))?;
        if reply.command_id != envelope.id {
            return Err(format!(
                "the response on `{subject}` correlates to command {} but the command was {}",
                reply.command_id, envelope.id
            )
            .into());
        }
        match reply.outcome {
            CommandOutcome::Ok(value) => Ok(value),
            CommandOutcome::Err(reason) => {
                Err(format!("the command on `{subject}` was refused: {reason}").into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_subjects_build_and_parse() -> SharedResult<()> {
        let id = Uuid::now_v7();
        let subject = command_subject("sandbox", Version::V0, "env", id.to_string(), "exec")?;
        assert_eq!(subject.to_string(), format!("sandbox.v0.env.{id}.cmd.exec"));
        let parts = parse_command_subject(&subject).expect("a command subject parses");
        assert_eq!(parts.kind, "env");
        assert_eq!(parts.resource_id, id.to_string());
        assert_eq!(parts.verb, "exec");
        Ok(())
    }

    #[test]
    fn plain_event_subjects_are_not_commands() -> SharedResult<()> {
        for raw in [
            "sandbox.v0.env.created",
            "sandbox.v0.env.ready",
            "iam.v0.audit.allow",
            "sandbox.v0.env.created.cmd",        // no verb
            "sandbox.v0.env.abc.cmd.exec.extra", // no .cmd. infix in either form
            "sandbox.v0.env.abc.notcmd.exec",    // no .cmd. infix
            "sandbox.v0.env.a.b.c.cmd.exec",     // too many segments
        ] {
            let subject = Subject::parse(raw)?;
            assert!(
                parse_command_subject(&subject).is_none(),
                "`{raw}` is not a command subject"
            );
        }
        Ok(())
    }

    #[test]
    fn connector_command_subjects_build_and_parse() -> SharedResult<()> {
        let id = Uuid::now_v7();
        let subject = connector_command_subject(
            "workflows",
            Version::V0,
            "action",
            "github",
            id.to_string(),
            "invoke",
        )?;
        assert_eq!(
            subject.to_string(),
            format!("workflows.v0.action.github.{id}.cmd.invoke")
        );
        let parts = parse_command_subject(&subject).expect("a connector command subject parses");
        assert_eq!(parts.kind, "action");
        assert_eq!(parts.connector.as_deref(), Some("github"));
        assert_eq!(parts.resource_id, id.to_string());
        assert_eq!(parts.verb, "invoke");

        // the plain form still parses with no connector
        let plain = command_subject("sandbox", Version::V0, "env", id.to_string(), "exec")?;
        let parts = parse_command_subject(&plain).expect("the plain form parses");
        assert_eq!(parts.connector, None);

        // the connector segment must match exactly at the registry
        let registry = CommandRegistry::new(vec![CommandContract {
            domain: "workflows".to_string(),
            version: Version::V0,
            kind: "action".to_string(),
            connector: Some("github".to_string()),
            verb: "invoke".to_string(),
            action: "workflows.action.invoke".to_string(),
            resource_kind: "ConnectorAction".to_string(),
            who: CommandWho::default(),
        }])?;
        let resolved = registry
            .resolve(&subject)
            .expect("the connector contract resolves");
        assert_eq!(resolved.contract.resource_kind, "ConnectorAction");
        assert_eq!(resolved.resource_id, id.to_string());
        let other_connector = connector_command_subject(
            "workflows",
            Version::V0,
            "action",
            "gitlab",
            id.to_string(),
            "invoke",
        )?;
        assert!(
            registry.resolve(&other_connector).is_none(),
            "another connector never resolves"
        );
        let plain_action =
            command_subject("workflows", Version::V0, "action", id.to_string(), "invoke")?;
        assert!(
            registry.resolve(&plain_action).is_none(),
            "the plain form never resolves a connector contract"
        );
        assert_eq!(
            registry.contracts()[0].filter()?.as_str(),
            "workflows.v0.action.github.*.cmd.invoke"
        );
        Ok(())
    }

    #[test]
    fn payload_hash_is_lowercase_hex_sha256() {
        // The well-known sha256 of "hello".
        assert_eq!(
            payload_hash(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    fn contract(verb: &str, action: &str) -> CommandContract {
        CommandContract {
            domain: "sandbox".to_string(),
            version: Version::V0,
            kind: "env".to_string(),
            connector: None,
            verb: verb.to_string(),
            action: action.to_string(),
            resource_kind: "Environment".to_string(),
            who: CommandWho::default(),
        }
    }

    #[test]
    fn the_registry_resolves_by_subject() -> SharedResult<()> {
        let registry = CommandRegistry::new(vec![
            contract("exec", "sandbox.env.exec"),
            contract("destroy", "sandbox.env.destroy"),
        ])?;
        let id = Uuid::now_v7();
        let exec = command_subject("sandbox", Version::V0, "env", id.to_string(), "exec")?;
        let resolved = registry.resolve(&exec).expect("the exec contract resolves");
        assert_eq!(resolved.contract.action, "sandbox.env.exec");
        assert_eq!(resolved.resource_id, id.to_string());

        let steal = command_subject("sandbox", Version::V0, "env", id.to_string(), "steal")?;
        assert!(
            registry.resolve(&steal).is_none(),
            "an undeclared verb denies"
        );
        let other_kind = command_subject("sandbox", Version::V0, "volume", id.to_string(), "exec")?;
        assert!(registry.resolve(&other_kind).is_none());
        let other_version = command_subject("sandbox", Version::V1, "env", id.to_string(), "exec")?;
        assert!(
            registry.resolve(&other_version).is_none(),
            "the contract is versioned with its subject"
        );
        Ok(())
    }

    #[test]
    fn the_registry_rejects_malformed_and_duplicate_contracts() {
        let mut empty_action = contract("exec", "");
        empty_action.verb = "exec".to_string();
        assert!(CommandRegistry::new(vec![empty_action]).is_err());

        let mut bad_segment = contract("exec", "sandbox.env.exec");
        bad_segment.kind = "ENV".to_string();
        assert!(CommandRegistry::new(vec![bad_segment]).is_err());

        assert!(
            CommandRegistry::new(vec![
                contract("exec", "sandbox.env.exec"),
                contract("exec", "sandbox.env.exec-again"),
            ])
            .is_err(),
            "one command subject, one contract"
        );
    }

    #[test]
    fn contract_filters_cover_every_resource() -> SharedResult<()> {
        let filter = contract("exec", "sandbox.env.exec").filter()?;
        assert_eq!(filter.as_str(), "sandbox.v0.env.*.cmd.exec");
        let id = Uuid::now_v7();
        let subject = command_subject("sandbox", Version::V0, "env", id.to_string(), "exec")?;
        assert!(filter.matches(&subject));
        Ok(())
    }

    #[test]
    fn who_deserializes_without_the_owner_field() -> SharedResult<()> {
        // Contracts serialized before the owner field existed still parse:
        // both fields default.
        let who: CommandWho = serde_json::from_str(r#"{"roles":["org-admin"]}"#)?;
        assert_eq!(who.roles, vec!["org-admin".to_string()]);
        assert!(!who.owner);
        assert!(!who.members);
        let who: CommandWho = serde_json::from_str(r#"{}"#)?;
        assert_eq!(who, CommandWho::default());
        let who: CommandWho = serde_json::from_str(r#"{"roles":["org-admin"],"owner":true}"#)?;
        assert!(who.owner);
        Ok(())
    }

    #[test]
    fn who_round_trips_with_and_without_the_members_field() -> SharedResult<()> {
        // The committed commands.json shape — every who-object written
        // before the members arm existed — parses identically: absent
        // means false.
        let who: CommandWho = serde_json::from_str(r#"{"roles":["org-admin"],"owner":true}"#)?;
        assert!(who.owner);
        assert!(!who.members);
        assert_eq!(
            who,
            CommandWho {
                roles: vec!["org-admin".to_string()],
                owner: true,
                members: false,
            }
        );

        // A who-object declaring the arm parses and round-trips.
        let who: CommandWho = serde_json::from_str(r#"{"roles":[],"owner":true,"members":true}"#)?;
        assert!(who.members);
        let json = serde_json::to_value(&who)?;
        assert_eq!(json["members"], true, "a declared arm serializes");
        assert_eq!(
            serde_json::from_value::<CommandWho>(json)?,
            who,
            "the members arm round-trips"
        );

        // An undeclared arm stays out of the serialized shape: the
        // committed contracts are byte-identical until a command uses it.
        let json = serde_json::to_value(&CommandWho {
            roles: Vec::new(),
            owner: false,
            members: false,
        })?;
        assert!(
            json.as_object()
                .expect("the who object")
                .get("members")
                .is_none(),
            "an unset members arm serializes to nothing: {json}"
        );
        let json = serde_json::to_value(&CommandWho {
            roles: Vec::new(),
            owner: true,
            members: false,
        })?;
        assert!(
            json.get("members").is_none(),
            "members false stays absent beside a declared owner: {json}"
        );
        Ok(())
    }

    #[test]
    fn replies_are_tagged_and_correlated() -> SharedResult<()> {
        let id = Uuid::now_v7();
        let ok = serde_json::to_string(&CommandReply::ok(id, 42))?;
        assert_eq!(
            ok,
            format!(r#"{{"command_id":"{id}","outcome":{{"Ok":42}}}}"#)
        );
        let err = serde_json::to_string(&CommandReply::<i32>::err(id, "denied"))?;
        assert_eq!(
            err,
            format!(r#"{{"command_id":"{id}","outcome":{{"Err":"denied"}}}}"#)
        );
        let parsed: CommandReply<i32> = serde_json::from_str(&ok)?;
        assert_eq!(parsed.command_id, id);
        assert_eq!(parsed.outcome, CommandOutcome::Ok(42));
        Ok(())
    }
}
