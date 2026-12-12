//! R1 production — the consumer-side command guard against the real IAM and
//! real NATS (ADR-0016).
//!
//! Postgres and NATS run as real containers, the iam server boots in process
//! exactly the way its own API tests boot it (migrations, contracts to Cedar,
//! the bootstrap admin, the audit subscriber), and every proof is minted
//! through iam's real `POST /v0/command-proofs` — the same endpoint
//! production publishers use. The guard under test is wired through the
//! production ports of `aioverload_events::command`:
//!
//! - `IamProofMinter` calls `POST /v0/command-proofs` with the publisher's
//!   own token;
//! - `IamProofVerifier` wraps iam's public-key `TokenVerifier`;
//! - `IamDelegationSource` reads iam's real introspection route with the
//!   proof as the credential;
//! - `IamCommandAuthorizer` composes iam's `Authorizer` over the Cedar
//!   schema and policies generated from the *same* command contracts the
//!   guard's registry resolves — one vocabulary for routes and commands;
//! - `FanoutAudit` records every decision and publishes it onto
//!   `iam.v0.audit.*` (the wire shape iam's subscriber persists), so the
//!   assertions read both the local rows and iam's own queryable trail.
//!
//! Proofs are credentials: no assertion ever prints one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    self, BoxFuture, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandDelegation,
    CommandOutcome, CommandRegistry, CommandReply, CommandWho, DelegationSource, IdempotencyStore,
    OwnerAttributes, OwnerResolver, ProofMinter, ProofVerifier, PublisherClaims, PublisherKind,
    command_subject, payload_hash,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::stream::{ConsumerSpec, Retention, StreamSpec};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_iam::audit::{AuditEvent, AuditKind};
use aioverload_iam::token::{TokenAuthority, TokenVerifier};

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a message or a processed command before giving up.
const WAIT: Duration = Duration::from_secs(10);

/// The specification of a crafted proof (see [`Stack::craft_proof`]).
struct CraftedProof<'a> {
    /// The command subject the proof binds to.
    subject: &'a Subject,
    /// The exact payload bytes the proof binds to.
    payload: &'a [u8],
    /// The publisher the proof names.
    subject_id: Uuid,
    /// The publisher kind.
    kind: PublisherKind,
    /// The scopes the proof carries.
    scopes: &'a [String],
    /// The on-behalf-of chain, for agent proofs.
    on_behalf_of: Option<command::DelegationActor>,
    /// The proof lifetime.
    ttl: Duration,
}

// ---------------------------------------------------------------------------
// The stack: Postgres + NATS in containers, the iam server in process.
// ---------------------------------------------------------------------------

/// The whole platform under test, booted once per test function.
struct Stack {
    /// The Postgres container (kept alive for the test's lifetime).
    _postgres: ContainerAsync<GenericImage>,
    /// The NATS container.
    _nats: ContainerAsync<Nats>,
    /// The NATS URL.
    nats_url: String,
    /// The iam API base URL.
    iam_base: String,
    /// The org-admin's token, for principal and delegation administration.
    admin_token: String,
    /// The platform signing authority the iam server was booted with — the
    /// test harness holds it the way iam's own tests do, to mint the crafted
    /// proofs real flows cannot produce (foreign agents, exceeded scopes).
    authority: Arc<TokenAuthority>,
    /// The public half of the signing pair, for the guard's verifier.
    public_key: String,
    /// The iam server task.
    iam_server: tokio::task::JoinHandle<TestResult<()>>,
}

impl Stack {
    /// Exchanges credentials for a real token through iam's own door.
    async fn exchange(&self, body: Value) -> TestResult<(String, Uuid)> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&body)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the exchange failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        Ok((
            body["token"]
                .as_str()
                .expect("the exchange returns a token")
                .to_string(),
            body["principal_id"]
                .as_str()
                .expect("the exchange returns the principal id")
                .parse()?,
        ))
    }

    /// Creates a machine principal with an API key and returns both.
    async fn create_machine(&self, name: &str, scopes: &[&str]) -> TestResult<(Uuid, String)> {
        let http = reqwest::Client::new();
        let response = http
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin_token)
            .json(&json!({ "kind": "machine", "name": name, "scopes": scopes }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(
                format!("the principal creation failed: {}", response.text().await?).into(),
            );
        }
        let body: Value = response.json().await?;
        let id: Uuid = body["id"]
            .as_str()
            .expect("the creation returns the id")
            .parse()?;
        let response = http
            .post(format!("{}/v0/api-keys", self.iam_base))
            .bearer_auth(&self.admin_token)
            .json(&json!({ "principal_id": id, "name": "test-key" }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the api key creation failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        Ok((
            id,
            body["plaintext"]
                .as_str()
                .expect("the key creation returns the plaintext")
                .to_string(),
        ))
    }

    /// Mints a command proof through iam's real endpoint, with the caller's
    /// token; `ttl_seconds` of `None` takes the configured maximum.
    async fn mint_proof(
        &self,
        token: &str,
        subject: &Subject,
        hash: &str,
        ttl_seconds: Option<u64>,
    ) -> TestResult<String> {
        let mut body = json!({ "subject": subject.to_string(), "payload_hash": hash });
        if let Some(ttl) = ttl_seconds {
            body["ttl_seconds"] = json!(ttl);
        }
        let response = reqwest::Client::new()
            .post(format!("{}/v0/command-proofs", self.iam_base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the proof mint failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        Ok(body["proof"]
            .as_str()
            .expect("the mint returns the proof")
            .to_string())
    }

    /// Mints a crafted proof with the test-held authority — the shapes the
    /// real flows cannot produce (a foreign agent, exceeded scopes, an
    /// expired delegation under a fresh proof).
    fn craft_proof(&self, spec: CraftedProof<'_>) -> TestResult<String> {
        let map_kind = |kind: PublisherKind| match kind {
            PublisherKind::Human => aioverload_iam::principal::PrincipalKind::Human,
            PublisherKind::Machine => aioverload_iam::principal::PrincipalKind::Machine,
            PublisherKind::Agent => aioverload_iam::principal::PrincipalKind::Agent,
        };
        let actor = spec
            .on_behalf_of
            .map(|actor| aioverload_iam::principal::Actor {
                id: actor.id,
                kind: map_kind(actor.kind),
                delegation_id: actor.delegation_id,
            });
        let audience = spec.subject.to_string();
        let hash = payload_hash(spec.payload);
        let issued = self.authority.issue(aioverload_iam::token::TokenRequest {
            subject: spec.subject_id,
            kind: map_kind(spec.kind),
            scopes: spec.scopes,
            on_behalf_of: actor,
            audience: Some(&audience),
            payload_hash: Some(&hash),
            ttl: spec.ttl,
        })?;
        Ok(issued.token)
    }

    /// Creates a delegation through iam's real endpoint and returns the
    /// response body (agent id, delegation id, agent token, scopes).
    async fn create_delegation(
        &self,
        delegator_token: &str,
        agent_name: &str,
        scopes: &[&str],
        ttl_seconds: Option<u64>,
    ) -> TestResult<Value> {
        let mut body = json!({ "agent_name": agent_name, "scopes": scopes });
        if let Some(ttl) = ttl_seconds {
            body["ttl_seconds"] = json!(ttl);
        }
        let response = reqwest::Client::new()
            .post(format!("{}/v0/delegations", self.iam_base))
            .bearer_auth(delegator_token)
            .json(&body)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the delegation failed: {}", response.text().await?).into());
        }
        Ok(response.json().await?)
    }

    /// Queries iam's own audit trail, the way an operator would.
    async fn audit_entries(&self, action: &str, principal_id: Uuid) -> TestResult<Vec<Value>> {
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit", self.iam_base))
            .bearer_auth(&self.admin_token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", principal_id.to_string()),
            ])
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the audit query failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        Ok(body["entries"].as_array().cloned().unwrap_or_default())
    }
}

/// Boots the whole stack: Postgres and NATS as real containers, the iam
/// server in process over them, exactly the way sandbox's guard tests boot
/// it.
async fn boot_stack() -> TestResult<Stack> {
    let postgres = GenericImage::new("postgres", "16-alpine")
        .with_exposed_port(5432.tcp())
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .start()
        .await?;
    let nats = Nats::default()
        .with_cmd(&NatsServerCmd::default().with_jetstream())
        .start()
        .await?;
    let db_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.get_host_port_ipv4(5432).await?
    );
    let nats_url = format!("nats://127.0.0.1:{}", nats.get_host_port_ipv4(4222).await?);

    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, ServerAudit};

    let pool = {
        // The port driver accepts connections before Postgres is ready, so
        // connect with retries.
        let mut attempt = 0;
        loop {
            attempt += 1;
            match aioverload_iam_server::db::connect(&db_url).await {
                Ok(pool) => break pool,
                Err(_not_ready_yet) if attempt < 30 => {
                    sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    return Err(format!("connecting to the test Postgres failed: {e}").into());
                }
            }
        }
    };
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    let authority = TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 100;
    config.nats.url = Some(nats_url.clone());
    config.validate()?;

    // The git/local events diamond: iam's `AuditPublisher` is typed on the
    // *published* events crate, which this test crate — the local events —
    // cannot name. iam persists its own audit events into Postgres directly
    // (the durable trail first), so the server boots without a bus
    // publisher, and the platform-trail subscriber iam would spawn is
    // replicated here over the local bus: every `iam.v0.audit.*` event —
    // this guard's decisions included — lands in iam's queryable store.
    let tokens = Arc::new(authority);
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), None));
    let state = Arc::new(IamState::new(
        config,
        store.pool().clone(),
        tokens.clone(),
        policies,
        audit,
        // Unified-workspace adaptation (ADR-0024 Round B): iam-server's
        // AppState::new gained `operator: Option<Arc<OperatorState>>` after
        // the iam revision this suite was published against; the guard
        // scenarios predate deployment credentials and run in legacy mode.
        None,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    let admin_password = "command-guard-test-admin".to_string();
    if !state.store.has_org_admin().await? {
        let hash = state.hasher.hash(&admin_password)?;
        let id = Uuid::now_v7();
        state
            .store
            .create_principal(id, "human", "admin", false, Some(&hash), None)
            .await?;
        state
            .store
            .grant_roles(id, &["org-admin".to_string()])
            .await?;
    }
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    // The platform-trail subscriber, replicated over the local bus (see the
    // diamond note above): foreign audit events — this guard's decisions —
    // are persisted into iam's store the way iam's own subscriber would.
    {
        let bus = EventBus::connect(nats_url.as_str()).await?;
        let store = state.store.clone();
        tokio::spawn(async move {
            let filter = SubjectFilter::new("iam.v0.audit.>")?;
            let mut events = bus.subscribe::<aioverload_iam::AuditEvent>(&filter).await?;
            while let Some(received) = events.next().await {
                if let Ok(received) = received {
                    let _ = store.insert_audit(&received.envelope.payload).await;
                }
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
    }
    let iam_router = aioverload_iam_server::router(state.clone(), false)?;
    let iam_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let iam_addr = iam_listener.local_addr()?;
    let iam_server = tokio::spawn(async move {
        axum::serve(
            iam_listener,
            iam_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the iam server failed: {e}"))?;
        Ok(())
    });
    let iam_base = format!("http://{iam_addr}");

    let probe = Stack {
        _postgres: postgres,
        _nats: nats,
        nats_url,
        iam_base,
        admin_token: String::new(),
        authority: tokens,
        public_key: signing_public,
        iam_server,
    };
    let (admin_token, _) = probe
        .exchange(json!({ "username": "admin", "password": admin_password }))
        .await?;
    Ok(Stack {
        admin_token,
        ..probe
    })
}

// ---------------------------------------------------------------------------
// The production ports, wired over the real iam.
// ---------------------------------------------------------------------------

/// The publish-side port: proofs from iam's real `POST /v0/command-proofs`.
struct IamProofMinter {
    /// The iam API base URL.
    base: String,
    /// The publisher's own token.
    token: String,
}

impl ProofMinter for IamProofMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        hash: &'a str,
    ) -> BoxFuture<'a, TestResult<String>> {
        Box::pin(async move {
            let response = reqwest::Client::new()
                .post(format!("{}/v0/command-proofs", self.base))
                .bearer_auth(&self.token)
                .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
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

/// Maps the platform's principal kinds onto the guard's vocabulary.
fn kind_of(kind: aioverload_iam::principal::PrincipalKind) -> PublisherKind {
    match kind {
        aioverload_iam::principal::PrincipalKind::Human => PublisherKind::Human,
        aioverload_iam::principal::PrincipalKind::Machine => PublisherKind::Machine,
        aioverload_iam::principal::PrincipalKind::Agent => PublisherKind::Agent,
    }
}

/// The consumer-side port: iam's public-key verifier, mapped to the guard's
/// claims.
struct IamProofVerifier {
    /// The verify-only half of the platform token authority.
    verifier: TokenVerifier,
}

impl ProofVerifier for IamProofVerifier {
    fn verify<'a>(&'a self, proof: &'a str) -> BoxFuture<'a, TestResult<PublisherClaims>> {
        Box::pin(async move {
            let claims = self
                .verifier
                .verify(proof)
                .map_err(|e| format!("the proof failed verification: {e}"))?;
            Ok(PublisherClaims {
                subject: claims.subject,
                kind: kind_of(claims.kind),
                scopes: claims.scopes,
                on_behalf_of: claims.on_behalf_of.map(|actor| command::DelegationActor {
                    id: actor.id,
                    kind: kind_of(actor.kind),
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

/// The chain-verification port: iam's real introspection route, read with
/// the *service's own* credential — the wiring that lets the guard's own
/// chain checks fire on the loaded record (iam's guard pre-empts a broken
/// chain when the publisher's own proof is the read credential: the parties
/// only may read, so a foreign agent's read is refused before the record is
/// even loaded). Production services hold a dedicated iam credential for
/// exactly this read; here the org-admin's token plays that role.
struct IamDelegationSource {
    /// The iam API base URL.
    base: String,
    /// The service credential the introspection reads present.
    token: String,
}

impl DelegationSource for IamDelegationSource {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        _proof: &'a str,
    ) -> BoxFuture<'a, TestResult<Option<CommandDelegation>>> {
        Box::pin(async move {
            let response = reqwest::Client::new()
                .get(format!("{}/v0/delegations/{delegation_id}", self.base))
                .bearer_auth(&self.token)
                .send()
                .await
                .map_err(|e| format!("the delegation read could not reach iam: {e}"))?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            // iam's guard resolves the Delegation resource's owner
            // attributes before the handler runs, so an unknown delegation
            // id denies 403 ("the resource is unknown to the attribute
            // resolver") rather than 404 — on this route that denial means
            // exactly "no such delegation".
            if response.status() == reqwest::StatusCode::FORBIDDEN {
                let body = response.text().await?;
                if body.contains("unknown to the attribute resolver") {
                    return Ok(None);
                }
                return Err(format!("iam refused the delegation read: {body}").into());
            }
            if !response.status().is_success() {
                return Err(format!(
                    "iam refused the delegation read: {}",
                    response.text().await?
                )
                .into());
            }
            let body: Value = response.json().await?;
            let field = |name: &str| {
                body[name]
                    .as_str()
                    .ok_or_else(|| format!("the introspection misses `{name}`"))
            };
            Ok(Some(CommandDelegation {
                id: field("delegation_id")?.parse()?,
                agent_id: field("agent_id")?.parse()?,
                delegator_id: field("delegator_id")?.parse()?,
                scopes: body["scopes"]
                    .as_array()
                    .map(|scopes| {
                        scopes
                            .iter()
                            .filter_map(|scope| scope.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                expires_at: field("expires_at")?.parse()?,
                revoked: body["revoked"].as_bool().unwrap_or(false),
            }))
        })
    }
}

/// The decision port: iam's `Authorizer` over the Cedar artifacts generated
/// from the same command contracts the guard's registry resolves.
struct IamCommandAuthorizer {
    /// The Cedar authorizer.
    inner: aioverload_iam::authorizer::Authorizer,
}

impl CommandAuthorizer for IamCommandAuthorizer {
    fn authorize<'a>(
        &'a self,
        decision: &'a CommandDecision<'a>,
    ) -> BoxFuture<'a, TestResult<CommandAuthorization>> {
        Box::pin(async move {
            let principal = aioverload_iam::principal::Principal {
                id: decision.principal.id,
                kind: match decision.principal.kind {
                    PublisherKind::Human => aioverload_iam::principal::PrincipalKind::Human,
                    PublisherKind::Machine => aioverload_iam::principal::PrincipalKind::Machine,
                    PublisherKind::Agent => aioverload_iam::principal::PrincipalKind::Agent,
                },
                name: decision.principal.id.to_string(),
                roles: decision.principal.roles.iter().cloned().collect(),
                scopes: decision.principal.scopes.iter().cloned().collect(),
                on_behalf_of: decision.principal.on_behalf_of.as_ref().map(|actor| {
                    aioverload_iam::principal::Actor {
                        id: actor.id,
                        kind: match actor.kind {
                            PublisherKind::Human => aioverload_iam::principal::PrincipalKind::Human,
                            PublisherKind::Machine => {
                                aioverload_iam::principal::PrincipalKind::Machine
                            }
                            PublisherKind::Agent => aioverload_iam::principal::PrincipalKind::Agent,
                        },
                        delegation_id: actor.delegation_id,
                    }
                }),
                disabled: false,
            };
            let resource = match decision.attributes {
                Some(attributes) => aioverload_iam::authorizer::Resource::with_attributes(
                    decision.resource_kind,
                    decision.resource_id,
                    aioverload_iam::resource::ResourceAttributes {
                        owner: attributes.owner.clone(),
                        members: attributes.members.clone(),
                    },
                ),
                None => aioverload_iam::authorizer::Resource::new(
                    decision.resource_kind,
                    decision.resource_id,
                ),
            };
            let context = aioverload_iam::authorizer::AuthContext {
                actor: principal.on_behalf_of.clone(),
                source: "nats".to_string(),
                method: "NATS".to_string(),
                path: decision.subject.to_string(),
            };
            let outcome = self
                .inner
                .authorize(&principal, decision.action, &resource, &context)
                .await;
            Ok(CommandAuthorization {
                allowed: outcome.allowed,
                reason: outcome.reason,
            })
        })
    }
}

/// The audit port: records every decision locally and publishes it onto
/// `iam.v0.audit.*` — the wire shape iam's subscriber persists — so tests
/// assert both the exact local rows and the platform trail.
struct FanoutAudit {
    /// The recorded events, in order.
    events: Mutex<Vec<CommandAuditEvent>>,
    /// The bus the mapped events are published on.
    bus: EventBus,
    /// The emitting service, as the envelope source.
    service: String,
}

impl FanoutAudit {
    /// A fan-out sink over a fresh recording vec and the given bus.
    fn new(bus: EventBus, service: &str) -> Arc<Self> {
        Arc::new(FanoutAudit {
            events: Mutex::new(Vec::new()),
            bus,
            service: service.to_string(),
        })
    }

    /// The recorded events, cloned out.
    fn events(&self) -> Vec<CommandAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl CommandAuditSink for FanoutAudit {
    fn audit<'a>(&'a self, event: &'a CommandAuditEvent) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event.clone());
            let mut mapped = AuditEvent::new(
                match event.kind {
                    CommandAuditKind::Allow => AuditKind::Allow,
                    CommandAuditKind::Deny => AuditKind::Deny,
                },
                event.source.clone(),
            )
            .with_action(event.action.clone())
            .with_resource(event.resource.clone())
            .with_reason(event.reason.clone())
            .with_context("subject", event.subject.clone());
            if let Some(principal) = event.principal_id {
                mapped = mapped.for_principal(principal);
            }
            if let Some(actor) = event.actor_id {
                mapped = mapped.with_context("actor_id", actor.to_string());
            }
            if let Some(delegation) = event.delegation_id {
                mapped = mapped.with_context("delegation_id", delegation.to_string());
            }
            if let Some(command) = event.command_id {
                mapped = mapped.with_context("command_id", command.to_string());
            }
            let subject = Subject::new(
                "iam",
                Version::V0,
                match event.kind {
                    CommandAuditKind::Allow => "audit.allow",
                    CommandAuditKind::Deny => "audit.deny",
                },
            )?;
            self.bus
                .publish(&subject, &EventEnvelope::new(self.service.clone(), mapped))
                .await
        })
    }
}

/// An audit sink that always fails — the fail-closed proof.
struct FailingAudit;

impl CommandAuditSink for FailingAudit {
    fn audit<'a>(&'a self, _event: &'a CommandAuditEvent) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async { Err("the audit sink is down".into()) })
    }
}

/// A delegation source returning a revoked record — the one chain break the
/// platform cannot produce yet (iam's revocation endpoint is a recorded
/// follow-up).
struct RevokedDelegationSource;

impl DelegationSource for RevokedDelegationSource {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        _proof: &'a str,
    ) -> BoxFuture<'a, TestResult<Option<CommandDelegation>>> {
        Box::pin(async move {
            Ok(Some(CommandDelegation {
                id: delegation_id,
                agent_id: Uuid::nil(),
                delegator_id: Uuid::nil(),
                scopes: Vec::new(),
                expires_at: chrono::Utc::now() + chrono::Duration::seconds(300),
                revoked: true,
            }))
        })
    }
}

/// The in-memory idempotence store of the tests: the service-side store
/// contract — an atomic begin (reserve or replay), a completion, and a
/// lease reclaiming reservations left by a crash. Shared by every guard
/// instance of a scenario, the way the owning service's Postgres store is
/// shared by its replicas.
#[derive(Default)]
struct InMemoryStore {
    /// The records, by command id.
    entries: Mutex<HashMap<Uuid, StoreEntry>>,
}

/// One idempotence record: a live reservation or a completed outcome.
enum StoreEntry {
    /// Reserved at the instant; reclaimed after the lease.
    Pending(std::time::Instant),
    /// Completed with the outcome bytes.
    Completed(Vec<u8>),
}

/// How long a reservation lives before a crashed attempt may be retried.
const STORE_LEASE: Duration = Duration::from_secs(30);

impl IdempotencyStore for InMemoryStore {
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, TestResult<CommandBegin>> {
        Box::pin(async move {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match entries.get(&command_id) {
                Some(StoreEntry::Completed(outcome)) => Ok(CommandBegin::Replay(outcome.clone())),
                Some(StoreEntry::Pending(at)) if at.elapsed() < STORE_LEASE => {
                    Ok(CommandBegin::InProgress)
                }
                // No record, or a reservation whose lease expired (the first
                // attempt crashed): reserve for this delivery.
                _ => {
                    entries.insert(command_id, StoreEntry::Pending(std::time::Instant::now()));
                    Ok(CommandBegin::Fresh)
                }
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async move {
            self.entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(command_id, StoreEntry::Completed(outcome.to_vec()));
            Ok(())
        })
    }
}

/// An idempotence store that always fails — the fail-closed proof.
struct FailingStore;

impl IdempotencyStore for FailingStore {
    fn begin<'a>(&'a self, _command_id: Uuid) -> BoxFuture<'a, TestResult<CommandBegin>> {
        Box::pin(async { Err("the store is down".into()) })
    }

    fn complete<'a>(
        &'a self,
        _command_id: Uuid,
        _outcome: &'a [u8],
    ) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async { Err("the store is down".into()) })
    }
}

// ---------------------------------------------------------------------------
// Scenario plumbing.
// ---------------------------------------------------------------------------

/// The command payload of the tests: a free-form identity claim (the
/// forgery target — the guard must never trust it) plus the work to do.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExecCommand {
    /// The identity the payload *claims* — never trusted.
    principal_id: Uuid,
    /// The command to run.
    command: String,
}

/// The handler's response: what ran and who the guard says ran it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ExecResponse {
    /// What ran.
    output: String,
    /// The verified principal the handler saw.
    executed_by: Uuid,
}

/// The command contracts of a scenario kind: exec and destroy for any
/// verified publisher, purge gated on the org-admin role (which never rides
/// a proof).
fn contracts(kind: &str) -> Vec<CommandContract> {
    let contract = |verb: &str, action: &str, roles: &[&str]| CommandContract {
        domain: "sandbox".to_string(),
        version: Version::V0,
        kind: kind.to_string(),
        connector: None,
        verb: verb.to_string(),
        action: action.to_string(),
        resource_kind: "Environment".to_string(),
        who: CommandWho {
            roles: roles.iter().map(|role| role.to_string()).collect(),
            owner: false,
            members: false,
        },
    };
    vec![
        contract("exec", &format!("sandbox.{kind}.exec"), &[]),
        contract("destroy", &format!("sandbox.{kind}.destroy"), &[]),
        contract("purge", &format!("sandbox.{kind}.purge"), &["org-admin"]),
    ]
}

/// The iam route-contract shape of the scenario's command contracts — the
/// data iam's policy generator turns into the Cedar schema and baseline
/// policies, so routes and commands share one vocabulary.
fn route_contracts_for(contracts: &[CommandContract]) -> Vec<aioverload_iam::guard::RouteContract> {
    contracts
        .iter()
        .map(|contract| aioverload_iam::guard::RouteContract {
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
        })
        .collect()
}

/// The Cedar authorizer over the policies generated from the given command
/// contracts.
fn cedar_authorizer_for(contracts: &[CommandContract]) -> TestResult<IamCommandAuthorizer> {
    let generated = aioverload_iam::policy_gen::generate(&route_contracts_for(contracts))?;
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policies.reload(&generated.schema, &generated.policies)?;
    Ok(IamCommandAuthorizer {
        inner: aioverload_iam::authorizer::Authorizer::new(policies),
    })
}

/// The Cedar authorizer over the policies generated from the scenario's
/// command contracts.
fn cedar_authorizer(kind: &str) -> TestResult<IamCommandAuthorizer> {
    cedar_authorizer_for(&contracts(kind))
}

/// A guard over the real iam ports, plus its probes.
struct TestGuard {
    /// How many times the handler ran.
    executions: Arc<AtomicUsize>,
    /// The serve task (it holds the guard alive).
    task: tokio::task::JoinHandle<TestResult<()>>,
}

impl TestGuard {
    /// Stops the serve task and lets the subscription wind down.
    async fn stop(self) {
        self.task.abort();
        sleep(Duration::from_millis(200)).await;
    }
}

/// Builds a guard serving `kind`'s commands on the given queue group, with
/// the given store and fan-out audit sink.
fn build_guard(
    stack: &Stack,
    kind: &str,
    queue_group: &str,
    store: Arc<dyn IdempotencyStore>,
    audit: Arc<FanoutAudit>,
    bus: EventBus,
) -> TestResult<TestGuard> {
    let guard = Arc::new(CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(IamDelegationSource {
            base: stack.iam_base.clone(),
            token: stack.admin_token.clone(),
        }),
        Arc::new(cedar_authorizer(kind)?),
        audit.clone(),
        store,
        "test-service",
    ));
    let executions = Arc::new(AtomicUsize::new(0));
    let counter = executions.clone();
    let filter = SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?;
    let queue_group = queue_group.to_string();
    let serving = guard.clone();
    let task = tokio::spawn(async move {
        serving
            .serve(
                &bus,
                &filter,
                &queue_group,
                move |request: CommandRequest<ExecCommand>| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(ExecResponse {
                            output: format!("ran {}", request.envelope.payload.command),
                            executed_by: request.principal.id,
                        })
                    }
                },
            )
            .await
    });
    Ok(TestGuard { executions, task })
}

/// Sends a raw command over core NATS request-reply and parses the tagged
/// reply. `proof` of `None` sends no proof header. A `no responders`
/// failure retries briefly — a freshly spawned guard's subscription may
/// still be registering (the same semantics `rpc` gives requests).
async fn send_command(
    bus: &EventBus,
    subject: &Subject,
    envelope: &EventEnvelope<ExecCommand>,
    proof: Option<&str>,
) -> TestResult<CommandReply<Value>> {
    let payload = serde_json::to_vec(envelope)?;
    let mut headers = async_nats::HeaderMap::new();
    if let Some(proof) = proof {
        headers.insert(command::PROOF_HEADER, proof);
    }
    let reply = timeout(WAIT, async {
        loop {
            match bus
                .client()
                .request_with_headers(subject.to_string(), headers.clone(), payload.clone().into())
                .await
            {
                Ok(reply) => break Ok(reply),
                Err(error) if error.kind() == async_nats::RequestErrorKind::NoResponders => {
                    sleep(Duration::from_millis(50)).await;
                }
                Err(error) => break Err(error),
            }
        }
    })
    .await
    .map_err(|_| format!("no responder on `{subject}` within {WAIT:?}").to_string())??;
    Ok(serde_json::from_slice(&reply.payload)?)
}

/// Waits until the probe reports true, or fails naming the expectation.
async fn wait_for(what: &str, probe: impl Fn() -> bool) -> TestResult<()> {
    timeout(WAIT, async {
        while !probe() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| format!("timed out waiting for {what}").to_string())?;
    Ok(())
}

/// A fresh exec command claiming a forged identity.
fn exec_envelope(forged: Uuid) -> EventEnvelope<ExecCommand> {
    EventEnvelope::new(
        "launcher-service",
        ExecCommand {
            principal_id: forged,
            command: "pytest -q".to_string(),
        },
    )
}

// ---------------------------------------------------------------------------
// The scenarios.
// ---------------------------------------------------------------------------

/// The full decision matrix over one boot: the happy path with its audit
/// trail, and every denial — wrong audience, modified payload, invalid or
/// missing proofs, an ordinary token, an expired proof, an undeclared
/// subject, and the admin role that never rides a proof. The payload's
/// forged identity is never trusted.
#[tokio::test]
async fn guard_decisions_over_real_iam() -> TestResult {
    let stack = boot_stack().await?;
    let kind = "envdec";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;
    let audit = FanoutAudit::new(bus.clone(), "test-service");
    let test = build_guard(
        &stack,
        kind,
        "svc-decisions",
        Arc::new(InMemoryStore::default()),
        audit.clone(),
        bus.clone(),
    )?;

    // The publisher: a machine principal with a real API key and token.
    let (publisher_id, api_key) = stack
        .create_machine("launcher-svc", &["events.sandbox"])
        .await?;
    let (publisher_token, _) = stack.exchange(json!({ "api_key": api_key })).await?;
    let minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: publisher_token.clone(),
    };

    // --- happy path: publish, guard, audit, correlated reply --------------
    let env = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, kind, env.to_string(), "exec")?;
    let forged = Uuid::now_v7();
    let envelope = exec_envelope(forged);
    let response: ExecResponse = bus.request_command(&subject, &envelope, &minter).await?;
    assert_eq!(response.output, "ran pytest -q");
    assert_eq!(
        response.executed_by, publisher_id,
        "the handler sees the proof's principal, never the payload's forged claim"
    );
    assert_ne!(response.executed_by, forged);
    assert_eq!(test.executions.load(Ordering::SeqCst), 1);

    // The audit row landed locally and on iam's own trail, naming the real
    // publisher — and no audit row anywhere carries a proof. (The trail
    // subscriber persists off the bus asynchronously, so the query polls.)
    let events = audit.events();
    let allow = events
        .iter()
        .find(|event| {
            event.command_id == Some(envelope.id) && event.kind == CommandAuditKind::Allow
        })
        .expect("the allow is recorded");
    assert_eq!(allow.principal_id, Some(publisher_id));
    assert_eq!(allow.action, format!("sandbox.{kind}.exec"));
    assert_eq!(allow.resource, format!("Environment::{env}"));
    let expected_resource = format!("Environment::{env}");
    let action = format!("sandbox.{kind}.exec");
    let mut found = false;
    for _ in 0..100 {
        let trail = stack.audit_entries(&action, publisher_id).await?;
        if trail.iter().any(|entry| {
            entry["resource"]
                .as_str()
                .is_some_and(|resource| resource == expected_resource)
        }) {
            found = true;
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(found, "the allow reached iam's queryable trail");

    // --- wrong audience: a proof for another env, and for another verb ----
    for wrong in [
        command_subject(
            "sandbox",
            Version::V0,
            kind,
            Uuid::now_v7().to_string(),
            "exec",
        )?,
        command_subject("sandbox", Version::V0, kind, env.to_string(), "destroy")?,
    ] {
        let envelope = exec_envelope(forged);
        let payload = serde_json::to_vec(&envelope)?;
        let proof = stack
            .mint_proof(&publisher_token, &subject, &payload_hash(&payload), None)
            .await?;
        let reply = send_command(&bus, &wrong, &envelope, Some(&proof)).await?;
        let CommandReply {
            outcome: command::CommandOutcome::Err(reason),
            ..
        } = reply
        else {
            panic!("a proof for `{subject}` must not transfer to `{wrong}`");
        };
        assert!(
            reason.contains("audience"),
            "the denial names the audience: {reason}"
        );
    }

    // --- modified payload: the hash binding breaks -------------------------
    let envelope = exec_envelope(forged);
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let tampered = exec_envelope(Uuid::now_v7());
    let reply = send_command(&bus, &subject, &tampered, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("a modified payload must break the proof");
    };
    assert!(
        reason.contains("payload bytes"),
        "the denial names the hash: {reason}"
    );

    // --- invalid proofs: garbage, foreign key, missing header, ordinary
    // token --------------------------------------------------------------
    let envelope = exec_envelope(forged);
    let reply = send_command(&bus, &subject, &envelope, Some("v4.public.garbage")).await?;
    assert!(
        matches!(reply.outcome, command::CommandOutcome::Err(_)),
        "garbage is denied: {:?}",
        reply.outcome
    );
    let foreign = TokenAuthority::generate()?;
    let foreign_audience = subject.to_string();
    let foreign_hash = payload_hash(&serde_json::to_vec(&envelope)?);
    let foreign_proof = foreign.issue(aioverload_iam::token::TokenRequest {
        subject: publisher_id,
        kind: aioverload_iam::principal::PrincipalKind::Machine,
        scopes: &[],
        on_behalf_of: None,
        audience: Some(&foreign_audience),
        payload_hash: Some(&foreign_hash),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&foreign_proof.token)).await?;
    assert!(
        matches!(reply.outcome, command::CommandOutcome::Err(_)),
        "a foreign key is denied"
    );
    let reply = send_command(&bus, &subject, &envelope, None).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("a command without a proof is denied");
    };
    assert!(
        reason.contains("no publisher proof"),
        "the denial names the missing proof"
    );
    // An ordinary token — valid, but with no command bindings — is not a proof.
    let reply = send_command(&bus, &subject, &envelope, Some(&publisher_token)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("an ordinary token is not a command proof");
    };
    assert!(
        reason.contains("not a command proof"),
        "the denial names the missing binding: {reason}"
    );

    // --- expired proof ------------------------------------------------------
    let envelope = exec_envelope(forged);
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            Some(1),
        )
        .await?;
    sleep(Duration::from_millis(2100)).await;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    assert!(
        matches!(reply.outcome, command::CommandOutcome::Err(_)),
        "an expired proof is denied"
    );

    // --- undeclared subject ---------------------------------------------------
    let steal = command_subject("sandbox", Version::V0, kind, env.to_string(), "steal")?;
    let envelope = exec_envelope(forged);
    let proof = stack
        .mint_proof(
            &publisher_token,
            &steal,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &steal, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("an undeclared command is denied");
    };
    assert!(
        reason.contains("no action/resource contract"),
        "the denial names the missing contract: {reason}"
    );

    // --- the admin role never rides a proof -----------------------------------
    let purge = command_subject("sandbox", Version::V0, kind, env.to_string(), "purge")?;
    let envelope = exec_envelope(forged);
    let proof = stack
        .mint_proof(
            &stack.admin_token,
            &purge,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &purge, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("the org-admin's proof must not carry the admin role");
    };
    assert!(
        reason.contains("no policy permits"),
        "the role-gated command denies even the org-admin: {reason}"
    );

    // Every denial above left the handler untouched: exactly one execution.
    assert_eq!(
        test.executions.load(Ordering::SeqCst),
        1,
        "only the happy path executed"
    );
    // And every decision was audited — allow and deny alike — without ever
    // carrying a proof.
    let events = audit.events();
    assert!(
        events
            .iter()
            .any(|event| event.kind == CommandAuditKind::Deny
                && event.action == "events.command.undeclared"),
        "the undeclared denial is audited: {events:?}"
    );
    let rendered = format!("{events:?}");
    assert!(
        !rendered.contains("v4.public."),
        "no audit event ever carries a proof"
    );

    test.stop().await;
    stack.iam_server.abort();
    Ok(())
}

/// The ADR-0012 chain verification over real iam introspection: a valid
/// chain evaluates on behalf of the delegator (roles stripped, the
/// delegation's scopes), and every broken chain denies — a foreign agent,
/// exceeded scopes, an unknown delegation, an expired one, a revoked one,
/// and an agent that names no delegation.
#[tokio::test]
async fn delegation_chains_over_real_iam() -> TestResult {
    let stack = boot_stack().await?;
    let kind = "envchain";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;
    let audit = FanoutAudit::new(bus.clone(), "test-service");
    let store = Arc::new(InMemoryStore::default());
    let test = build_guard(
        &stack,
        kind,
        "svc-chains",
        store.clone(),
        audit.clone(),
        bus.clone(),
    )?;

    // The delegator: a machine with two scopes, delegating a strictly
    // smaller subset.
    let (delegator_id, delegator_key) = stack
        .create_machine("launcher-delegator", &["events.sandbox", "events.run"])
        .await?;
    let (delegator_token, _) = stack.exchange(json!({ "api_key": delegator_key })).await?;
    let delegation = stack
        .create_delegation(&delegator_token, "agent-a", &["events.sandbox"], None)
        .await?;
    let agent_id: Uuid = delegation["agent_id"].as_str().expect("agent id").parse()?;
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("delegation id")
        .parse()?;
    let agent_token = delegation["token"]
        .as_str()
        .expect("agent token")
        .to_string();

    let env = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, kind, env.to_string(), "exec")?;

    // --- the valid chain: evaluate on behalf of the delegator -------------
    let minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: agent_token,
    };
    let envelope = exec_envelope(Uuid::now_v7());
    let response: ExecResponse = bus.request_command(&subject, &envelope, &minter).await?;
    assert_eq!(
        response.executed_by, delegator_id,
        "a chain-valid agent exercises the delegator's authority"
    );
    let events = audit.events();
    let allow = events
        .iter()
        .find(|event| {
            event.command_id == Some(envelope.id) && event.kind == CommandAuditKind::Allow
        })
        .expect("the allow is recorded");
    assert_eq!(
        allow.principal_id,
        Some(agent_id),
        "audit attribution names the agent, never the substituted delegator"
    );
    assert_eq!(allow.actor_id, Some(delegator_id));
    assert_eq!(allow.delegation_id, Some(delegation_id));

    // --- broken chains, each denied -----------------------------------------
    let envelope_bytes = |envelope: &EventEnvelope<ExecCommand>| serde_json::to_vec(envelope);
    let expect_deny = |reply: CommandReply<Value>, needle: &str| {
        let CommandReply {
            outcome: command::CommandOutcome::Err(reason),
            ..
        } = reply
        else {
            panic!("the broken chain must be denied (expected `{needle}`)");
        };
        assert!(
            reason.contains(needle),
            "the denial names the break (`{needle}`): {reason}"
        );
    };

    // A foreign agent: agent B presenting agent A's delegation.
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: Uuid::now_v7(),
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string()],
        on_behalf_of: Some(command::DelegationActor {
            id: delegator_id,
            kind: PublisherKind::Machine,
            delegation_id: Some(delegation_id),
        }),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "agent does not match");

    // Exceeded scopes: the proof claims more than the delegation grants.
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: agent_id,
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string(), "events.audit".to_string()],
        on_behalf_of: Some(command::DelegationActor {
            id: delegator_id,
            kind: PublisherKind::Machine,
            delegation_id: Some(delegation_id),
        }),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "scopes exceed");

    // An unknown delegation.
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: agent_id,
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string()],
        on_behalf_of: Some(command::DelegationActor {
            id: delegator_id,
            kind: PublisherKind::Machine,
            delegation_id: Some(Uuid::now_v7()),
        }),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "no longer exists");

    // An expired delegation under a fresh proof.
    let short = stack
        .create_delegation(
            &delegator_token,
            "agent-short",
            &["events.sandbox"],
            Some(1),
        )
        .await?;
    let short_agent: Uuid = short["agent_id"].as_str().expect("agent id").parse()?;
    let short_delegation: Uuid = short["delegation_id"]
        .as_str()
        .expect("delegation id")
        .parse()?;
    sleep(Duration::from_millis(2100)).await;
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: short_agent,
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string()],
        on_behalf_of: Some(command::DelegationActor {
            id: delegator_id,
            kind: PublisherKind::Machine,
            delegation_id: Some(short_delegation),
        }),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "delegation expired");

    // An agent that names no delegation.
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: agent_id,
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string()],
        on_behalf_of: None,
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "always acts through a delegation");

    // A revoked delegation (the one break iam cannot produce yet — its
    // revocation endpoint is a recorded follow-up — so the source is
    // stubbed; everything else stays real). The main guard stops first, so
    // only the revoked-source guard answers.
    let main_executions = test.executions.clone();
    test.stop().await;
    let revoked_executions = Arc::new(AtomicUsize::new(0));
    let revoked_guard = CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(RevokedDelegationSource),
        Arc::new(cedar_authorizer(kind)?),
        audit.clone(),
        store.clone(),
        "test-service",
    );
    let counter = revoked_executions.clone();
    let filter = SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?;
    let revoked_bus = bus.clone();
    let revoked_task = tokio::spawn(async move {
        revoked_guard
            .serve(
                &revoked_bus,
                &filter,
                "svc-revoked",
                move |request: CommandRequest<ExecCommand>| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(ExecResponse {
                            output: "never".to_string(),
                            executed_by: request.principal.id,
                        })
                    }
                },
            )
            .await
    });
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack.craft_proof(CraftedProof {
        subject: &subject,
        payload: &envelope_bytes(&envelope)?,
        subject_id: agent_id,
        kind: PublisherKind::Agent,
        scopes: &["events.sandbox".to_string()],
        on_behalf_of: Some(command::DelegationActor {
            id: delegator_id,
            kind: PublisherKind::Machine,
            delegation_id: Some(delegation_id),
        }),
        ttl: Duration::from_secs(60),
    })?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    expect_deny(reply, "revoked");
    assert_eq!(revoked_executions.load(Ordering::SeqCst), 0);
    revoked_task.abort();

    assert_eq!(
        main_executions.load(Ordering::SeqCst),
        1,
        "only the valid chain executed"
    );

    stack.iam_server.abort();
    Ok(())
}

/// Idempotence and topology over real NATS and JetStream: a same-instance
/// replay is absorbed, a cross-instance replay executes exactly once (the
/// store is the only authority), a queue group processes each command once,
/// JetStream deduplicates the envelope id, and a proof stored in the stream
/// is re-verified from the stored bytes.
#[tokio::test]
async fn replay_idempotence_and_topology() -> TestResult {
    let stack = boot_stack().await?;
    let kind = "envidem";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;
    let store = Arc::new(InMemoryStore::default());
    let audit = FanoutAudit::new(bus.clone(), "test-service");
    let test = build_guard(
        &stack,
        kind,
        "svc-idem",
        store.clone(),
        audit.clone(),
        bus.clone(),
    )?;

    let (publisher_id, api_key) = stack
        .create_machine("launcher-idem", &["events.sandbox"])
        .await?;
    let (publisher_token, _) = stack.exchange(json!({ "api_key": api_key })).await?;
    let minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: publisher_token.clone(),
    };

    // --- same-instance replay: the jti fast path replays the outcome ------
    let env = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, kind, env.to_string(), "exec")?;
    let envelope = exec_envelope(Uuid::now_v7());
    let payload = serde_json::to_vec(&envelope)?;
    let proof = stack
        .mint_proof(&publisher_token, &subject, &payload_hash(&payload), None)
        .await?;
    let first = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let second = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    assert_eq!(first, second, "the replayed outcome is byte-identical");
    assert_eq!(test.executions.load(Ordering::SeqCst), 1, "executed once");
    let events = audit.events();
    assert!(
        events
            .iter()
            .any(|event| event.action == "events.command.replay"
                && event.command_id == Some(envelope.id)),
        "the replay is audited as a replay"
    );

    // --- cross-instance replay: a fresh instance (empty jti cache) sharing
    // the store never re-executes ------------------------------------------
    test.stop().await;
    let second_audit = FanoutAudit::new(bus.clone(), "test-service");
    let second_instance = build_guard(
        &stack,
        kind,
        "svc-idem",
        store.clone(),
        second_audit.clone(),
        bus.clone(),
    )?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    assert_eq!(
        reply, first,
        "the recorded outcome is replayed across instances"
    );
    assert_eq!(
        second_instance.executions.load(Ordering::SeqCst),
        0,
        "the second instance never re-executed — only the shared store is authoritative"
    );
    assert!(
        second_audit
            .events()
            .iter()
            .any(|event| event.action == "events.command.replay"
                && event.command_id == Some(envelope.id)),
        "the cross-instance replay is audited as a replay"
    );
    second_instance.stop().await;

    // --- the queue group: two instances, each command exactly once ---------
    let group_store = Arc::new(InMemoryStore::default());
    let group_audit = FanoutAudit::new(bus.clone(), "test-service");
    let instance_a = build_guard(
        &stack,
        kind,
        "svc-group",
        group_store.clone(),
        group_audit.clone(),
        bus.clone(),
    )?;
    let instance_b = build_guard(
        &stack,
        kind,
        "svc-group",
        group_store.clone(),
        group_audit.clone(),
        bus.clone(),
    )?;
    for _ in 0..6 {
        let envelope = exec_envelope(Uuid::now_v7());
        let payload = serde_json::to_vec(&envelope)?;
        let proof = stack
            .mint_proof(&publisher_token, &subject, &payload_hash(&payload), None)
            .await?;
        let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
        assert_eq!(reply.command_id, envelope.id, "the response correlates");
        let command::CommandOutcome::Ok(response) = reply.outcome else {
            panic!("the command must be accepted: {:?}", reply.outcome);
        };
        let response: ExecResponse = serde_json::from_value(response)?;
        assert_eq!(response.executed_by, publisher_id);
    }
    let total =
        instance_a.executions.load(Ordering::SeqCst) + instance_b.executions.load(Ordering::SeqCst);
    assert_eq!(
        total, 6,
        "each command was processed exactly once across the group"
    );
    instance_a.stop().await;
    instance_b.stop().await;

    // --- JetStream: Nats-Msg-Id dedup, WorkQueue consumption, and the
    // stored proof re-verified from the stored bytes -----------------------
    let stream_name = format!("SANDBOX_CMD_{}", &Uuid::now_v7().simple().to_string()[..12]);
    let jetstream = bus.jetstream();
    jetstream
        .get_or_create_stream(
            &StreamSpec::new(
                &stream_name,
                vec![SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?],
            )
            .with_retention(Retention::WorkQueue)
            .with_duplicate_window(Duration::from_secs(15 * 60)),
        )
        .await?;
    let durable_env = Uuid::now_v7();
    let durable_subject = command_subject(
        "sandbox",
        Version::V0,
        kind,
        durable_env.to_string(),
        "exec",
    )?;
    let durable_envelope = exec_envelope(Uuid::now_v7());
    let first_ack = bus
        .publish_command(&durable_subject, &durable_envelope, &minter)
        .await?;
    assert!(!first_ack.duplicate, "the first publish is stored");
    let second_ack = bus
        .publish_command(&durable_subject, &durable_envelope, &minter)
        .await?;
    assert!(
        second_ack.duplicate,
        "the same envelope id deduplicates at the stream (Nats-Msg-Id)"
    );
    assert_eq!(first_ack.sequence, second_ack.sequence);

    // The durable consumer is created AFTER the publish: what it reads is
    // the stored message, and the guard re-verifies the stored proof over
    // the stored bytes before executing.
    let stream = jetstream.get_stream(&stream_name).await?;
    let consumer = stream
        .durable_consumer(&ConsumerSpec::new(
            format!("durable-{kind}"),
            Some(SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?),
        ))
        .await?;
    let durable_store = Arc::new(InMemoryStore::default());
    let durable_audit = FanoutAudit::new(bus.clone(), "test-service");
    let durable_executions = Arc::new(AtomicUsize::new(0));
    let durable_guard = Arc::new(CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(IamDelegationSource {
            base: stack.iam_base.clone(),
            token: stack.admin_token.clone(),
        }),
        Arc::new(cedar_authorizer(kind)?),
        durable_audit.clone(),
        durable_store.clone(),
        "test-service",
    ));
    let counter = durable_executions.clone();
    let durable_task = tokio::spawn(async move {
        durable_guard
            .serve_stream(&consumer, move |request: CommandRequest<ExecCommand>| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok(ExecResponse {
                        output: format!("ran {}", request.envelope.payload.command),
                        executed_by: request.principal.id,
                    })
                }
            })
            .await
    });
    wait_for("the stored command to execute", || {
        durable_executions.load(Ordering::SeqCst) == 1
    })
    .await?;
    let drained = timeout(WAIT, async {
        loop {
            if stream
                .info()
                .await
                .map(|info| info.state.messages == 0)
                .unwrap_or(false)
            {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "the WorkQueue stream removed the acknowledged command"
    );
    assert!(
        durable_audit
            .events()
            .iter()
            .any(|event| event.command_id == Some(durable_envelope.id)
                && event.kind == CommandAuditKind::Allow),
        "the stored command's allow is audited"
    );
    durable_task.abort();

    stack.iam_server.abort();
    Ok(())
}

/// The transport wall, enforced by the server: scoped credentials confine
/// what each publisher may publish, between resources — and a refused
/// publish is never delivered, never acknowledged, never stored.
/// (Production credentials are iam-minted nkey account JWTs; the
/// server-side allow-list semantics proven here are the same, exercised
/// with user/password entries exactly the way the accepted R1 spike did.)
#[tokio::test]
async fn acl_confines_publishers_between_resources() -> TestResult {
    let alice_env = Uuid::now_v7();
    let bob_env = Uuid::now_v7();
    let config = format!(
        r#"port: 4222
jetstream: enabled
authorization: {{
  users: [
    {{ user: "admin", password: "admin-secret" }},
    {{ user: "alice", password: "alice-secret", permissions: {{
        publish: {{ allow: ["sandbox.v0.envacl.{alice_env}.>"] }},
        subscribe: {{ allow: ["_INBOX.>", "sandbox.v0.envacl.{alice_env}.>"] }}
      }} }},
    {{ user: "bob", password: "bob-secret", permissions: {{
        publish: {{ allow: ["sandbox.v0.envacl.{bob_env}.>"] }},
        subscribe: {{ allow: ["_INBOX.>", "sandbox.v0.envacl.{bob_env}.>"] }}
      }} }}
  ]
}}
"#
    );
    let container = GenericImage::new("nats", "2.10.14")
        .with_exposed_port(4222.tcp())
        .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
        .with_copy_to("/etc/nats/guard.conf", config.into_bytes())
        .with_cmd(["-c", "/etc/nats/guard.conf"])
        .start()
        .await?;
    let url = format!(
        "nats://127.0.0.1:{}",
        container.get_host_port_ipv4(4222).await?
    );
    let connect_as = |user: &str, password: &str| {
        let options = async_nats::ConnectOptions::new()
            .user_and_password(user.to_string(), password.to_string())
            .request_timeout(Some(WAIT));
        async_nats::connect_with_options(url.clone(), options)
    };
    let alice = connect_as("alice", "alice-secret").await?;
    let bob = connect_as("bob", "bob-secret").await?;
    let admin = connect_as("admin", "admin-secret").await?;

    let bob_exec = command_subject(
        "sandbox",
        Version::V0,
        "envacl",
        bob_env.to_string(),
        "exec",
    )?;
    let alice_exec = command_subject(
        "sandbox",
        Version::V0,
        "envacl",
        alice_env.to_string(),
        "exec",
    )?;

    let mut bob_watch = admin
        .subscribe(format!("sandbox.v0.envacl.{bob_env}.>"))
        .await?;
    // Prove the subscription is registered before the out-of-scope publish:
    // the server processes one connection's operations in order, so admin's
    // own probe comes back only once the SUB is active.
    admin
        .publish(
            format!("sandbox.v0.envacl.{bob_env}.created"),
            "probe".into(),
        )
        .await?;
    timeout(WAIT, bob_watch.next())
        .await?
        .expect("admin's probe must come back");

    // In scope: alice publishes on her own environment; the server delivers.
    // The subscription rides alice's own connection, so her probe coming
    // back proves the SUB is active before the assertion publish (the server
    // processes one connection's operations in order).
    let mut alice_watch = alice
        .subscribe(format!("sandbox.v0.envacl.{alice_env}.>"))
        .await?;
    alice
        .publish(alice_exec.to_string(), "in-scope".into())
        .await?;
    let message = timeout(WAIT, alice_watch.next())
        .await?
        .expect("the in-scope publish must be delivered");
    assert_eq!(message.payload.as_ref(), b"in-scope");

    // Out of scope: alice publishes on bob's environment — never delivered,
    // and (for the JetStream path) never acknowledged nor stored.
    alice.publish(bob_exec.to_string(), "forged".into()).await?;
    alice.flush().await?;
    let delivered = timeout(Duration::from_millis(1500), bob_watch.next()).await;
    assert!(
        delivered.is_err(),
        "a publish outside alice's scope must never be delivered"
    );
    let admin_jetstream = async_nats::jetstream::new(admin.clone());
    admin_jetstream
        .create_stream(async_nats::jetstream::stream::Config {
            name: "ENVACL_CMD".to_string(),
            subjects: vec!["sandbox.v0.envacl.>".to_string()],
            storage: async_nats::jetstream::stream::StorageType::File,
            ..Default::default()
        })
        .await?;
    let alice_jetstream = async_nats::jetstream::new(alice.clone());
    let denied = timeout(Duration::from_secs(5), async {
        alice_jetstream
            .publish(bob_exec.to_string(), "forged".into())
            .await?
            .await
    })
    .await;
    assert!(
        !matches!(denied, Ok(Ok(_))),
        "an out-of-scope JetStream publish must not be acknowledged: {denied:?}"
    );
    let info = admin_jetstream
        .get_stream("ENVACL_CMD")
        .await?
        .get_info()
        .await?;
    assert_eq!(info.state.messages, 0, "the refused publish was not stored");
    let _ = bob;
    Ok(())
}

/// The fail-closed pair: an allow that cannot be audited is withdrawn, and
/// a store that cannot decide skips the handler — the handler never runs in
/// either case.
#[tokio::test]
async fn audit_and_store_failures_fail_closed() -> TestResult {
    let stack = boot_stack().await?;
    let kind = "envfail";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;

    let (_publisher_id, api_key) = stack
        .create_machine("launcher-fail", &["events.sandbox"])
        .await?;
    let (publisher_token, _) = stack.exchange(json!({ "api_key": api_key })).await?;
    let env = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, kind, env.to_string(), "exec")?;
    let filter = SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?;
    let executions = Arc::new(AtomicUsize::new(0));

    // --- the audit failure: the allow is withdrawn, the handler never runs --
    let failing_audit_guard = Arc::new(CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(IamDelegationSource {
            base: stack.iam_base.clone(),
            token: stack.admin_token.clone(),
        }),
        Arc::new(cedar_authorizer(kind)?),
        Arc::new(FailingAudit),
        Arc::new(InMemoryStore::default()),
        "test-service",
    ));
    let counter = executions.clone();
    let serving = failing_audit_guard.clone();
    let failing_bus = bus.clone();
    let audit_filter = filter.clone();
    let audit_task = tokio::spawn(async move {
        serving
            .serve(
                &failing_bus,
                &audit_filter,
                "svc-fail-audit",
                move |request: CommandRequest<ExecCommand>| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(ExecResponse {
                            output: "never".to_string(),
                            executed_by: request.principal.id,
                        })
                    }
                },
            )
            .await
    });
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("an unauditable allow must not stand");
    };
    assert!(
        reason.contains("could not be audited"),
        "the reply names the withdrawn allow: {reason}"
    );
    assert_eq!(
        executions.load(Ordering::SeqCst),
        0,
        "the handler never ran without its audit"
    );
    audit_task.abort();
    sleep(Duration::from_millis(200)).await;

    // --- the store failure: no idempotence decision, no execution -----------
    let store_fail_guard = Arc::new(CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(IamDelegationSource {
            base: stack.iam_base.clone(),
            token: stack.admin_token.clone(),
        }),
        Arc::new(cedar_authorizer(kind)?),
        FanoutAudit::new(bus.clone(), "test-service"),
        Arc::new(FailingStore),
        "test-service",
    ));
    let counter = executions.clone();
    let serving = store_fail_guard.clone();
    let store_bus = bus.clone();
    let store_task = tokio::spawn(async move {
        serving
            .serve(
                &store_bus,
                &filter,
                "svc-fail-store",
                move |request: CommandRequest<ExecCommand>| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(ExecResponse {
                            output: "never".to_string(),
                            executed_by: request.principal.id,
                        })
                    }
                },
            )
            .await
    });
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("an undecidable idempotence must not execute");
    };
    assert!(
        reason.contains("idempotence store"),
        "the reply names the store failure: {reason}"
    );
    assert_eq!(
        executions.load(Ordering::SeqCst),
        0,
        "the handler never ran without the idempotence decision"
    );
    store_task.abort();

    stack.iam_server.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// Ownership (ADR-0012): the owner arm over the real stack.
// ---------------------------------------------------------------------------

/// The owner resolver of the ownership scenario: the owning service's own
/// data (a map the test mutates between decisions, proving per-decision
/// freshness), with a fail switch for the fail-closed proof.
struct MapOwners {
    /// Resource id → owner principal ids.
    map: Mutex<HashMap<String, Vec<Uuid>>>,
    /// Whether the resolver fails instead of answering.
    fail: std::sync::atomic::AtomicBool,
}

impl MapOwners {
    /// An empty resolver.
    fn new() -> Arc<Self> {
        Arc::new(MapOwners {
            map: Mutex::new(HashMap::new()),
            fail: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Sets the owners of one resource.
    fn set(&self, id: Uuid, owners: Vec<Uuid>) {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.to_string(), owners);
    }

    /// Removes one resource (the resolver then answers "unknown").
    fn remove(&self, id: Uuid) {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id.to_string());
    }
}

impl OwnerResolver for MapOwners {
    fn resolve<'a>(
        &'a self,
        _kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, TestResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("the owner store is down".into());
            }
            Ok(self
                .map
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(id)
                .map(|owner| OwnerAttributes {
                    owner: owner.clone(),
                    members: Vec::new(),
                }))
        })
    }
}

/// The ownership contract of the scenario: exec gated on the org-admin role
/// or the resolved owners — the shape the first sandbox command face needs.
fn ownership_contracts(kind: &str) -> Vec<CommandContract> {
    vec![CommandContract {
        domain: "sandbox".to_string(),
        version: Version::V0,
        kind: kind.to_string(),
        connector: None,
        verb: "exec".to_string(),
        action: format!("sandbox.{kind}.exec"),
        resource_kind: "Environment".to_string(),
        who: CommandWho {
            roles: vec!["org-admin".to_string()],
            owner: true,
            members: false,
        },
    }]
}

/// Builds a guard over the ownership contracts, with or without the owner
/// resolver, serving on the given queue group.
fn build_ownership_guard(
    stack: &Stack,
    kind: &str,
    queue_group: &str,
    resolver: Option<Arc<dyn OwnerResolver>>,
    audit: Arc<FanoutAudit>,
    bus: EventBus,
) -> TestResult<TestGuard> {
    let guard = Arc::new(
        CommandGuard::new(
            CommandRegistry::new(ownership_contracts(kind))?,
            Arc::new(IamProofVerifier {
                verifier: TokenVerifier::from_public_key(&stack.public_key)?,
            }),
            Arc::new(IamDelegationSource {
                base: stack.iam_base.clone(),
                token: stack.admin_token.clone(),
            }),
            Arc::new(cedar_authorizer_for(&ownership_contracts(kind))?),
            audit,
            Arc::new(InMemoryStore::default()),
            "test-service",
        )
        .with_owners(resolver),
    );
    let executions = Arc::new(AtomicUsize::new(0));
    let counter = executions.clone();
    let filter = SubjectFilter::new(format!("sandbox.v0.{kind}.*.cmd.>"))?;
    let queue_group = queue_group.to_string();
    let serving = guard.clone();
    let task = tokio::spawn(async move {
        serving
            .serve(
                &bus,
                &filter,
                &queue_group,
                move |request: CommandRequest<ExecCommand>| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(ExecResponse {
                            output: format!("ran {}", request.envelope.payload.command),
                            executed_by: request.principal.id,
                        })
                    }
                },
            )
            .await
    });
    Ok(TestGuard { executions, task })
}

/// Ownership over the real stack: the owner allows, a foreign publisher
/// denies, an unknown resource denies uniformly, a failing resolver fails
/// closed, no resolver leaves the owner arm dead, and a delegated agent
/// exercises its delegator's ownership — never its own.
#[tokio::test]
async fn ownership_over_real_iam() -> TestResult {
    let stack = boot_stack().await?;
    let kind = "envown";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;
    let owners = MapOwners::new();
    let audit = FanoutAudit::new(bus.clone(), "test-service");
    let test = build_ownership_guard(
        &stack,
        kind,
        "svc-owners",
        Some(owners.clone()),
        audit.clone(),
        bus.clone(),
    )?;

    let (publisher_id, api_key) = stack
        .create_machine("launcher-owner", &["events.sandbox"])
        .await?;
    let (publisher_token, _) = stack.exchange(json!({ "api_key": api_key })).await?;
    let minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: publisher_token.clone(),
    };
    let env = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, kind, env.to_string(), "exec")?;

    // --- the owner allows; the resolution is fresh per decision ------------
    owners.set(env, vec![publisher_id]);
    let envelope = exec_envelope(Uuid::now_v7());
    let response: ExecResponse = bus.request_command(&subject, &envelope, &minter).await?;
    assert_eq!(response.executed_by, publisher_id);
    assert_eq!(test.executions.load(Ordering::SeqCst), 1);
    let events = audit.events();
    let allow = events
        .iter()
        .find(|event| {
            event.command_id == Some(envelope.id) && event.kind == CommandAuditKind::Allow
        })
        .expect("the owner allow is audited");
    assert_eq!(allow.principal_id, Some(publisher_id));

    // --- a foreign publisher denies -----------------------------------------
    owners.set(env, vec![Uuid::now_v7()]);
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("a foreign publisher must be denied");
    };
    assert!(
        reason.contains("no policy permits"),
        "the foreign deny is the Cedar deny: {reason}"
    );
    assert_eq!(test.executions.load(Ordering::SeqCst), 1);

    // --- ownership is fresh per decision: the publisher owns again ---------
    owners.set(env, vec![publisher_id]);
    let envelope = exec_envelope(Uuid::now_v7());
    let response: ExecResponse = bus.request_command(&subject, &envelope, &minter).await?;
    assert_eq!(response.executed_by, publisher_id);
    assert_eq!(test.executions.load(Ordering::SeqCst), 2);

    // --- an unknown resource denies uniformly --------------------------------
    owners.remove(env);
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("an unknown resource must be denied");
    };
    assert!(
        reason.contains("unknown to the owner resolver"),
        "the denial names the unknown resource: {reason}"
    );
    assert_eq!(test.executions.load(Ordering::SeqCst), 2);

    // --- a failing resolver fails closed --------------------------------------
    owners.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("a failing resolver must fail closed");
    };
    assert!(
        reason.contains("could not be resolved"),
        "the failure names the resolver: {reason}"
    );
    assert_eq!(test.executions.load(Ordering::SeqCst), 2);
    owners
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // --- a delegated agent exercises its delegator's ownership ---------------
    let (delegator_id, delegator_key) = stack
        .create_machine("launcher-owner-deleg", &["events.sandbox", "events.run"])
        .await?;
    let (delegator_token, _) = stack.exchange(json!({ "api_key": delegator_key })).await?;
    let delegation = stack
        .create_delegation(&delegator_token, "agent-owner", &["events.sandbox"], None)
        .await?;
    let agent_id: Uuid = delegation["agent_id"].as_str().expect("agent id").parse()?;
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("delegation id")
        .parse()?;
    let agent_token = delegation["token"]
        .as_str()
        .expect("agent token")
        .to_string();
    let agent_minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: agent_token,
    };

    // The delegator owns: the chain-valid agent allows — the owner compared
    // is the delegator (evaluate-on-behalf-of), never the agent.
    owners.set(env, vec![delegator_id]);
    let envelope = exec_envelope(Uuid::now_v7());
    let response: ExecResponse = bus
        .request_command(&subject, &envelope, &agent_minter)
        .await?;
    assert_eq!(
        response.executed_by, delegator_id,
        "the delegated owner exercises the delegator's ownership"
    );
    let events = audit.events();
    let allow = events
        .iter()
        .find(|event| {
            event.command_id == Some(envelope.id) && event.kind == CommandAuditKind::Allow
        })
        .expect("the delegated allow is audited");
    assert_eq!(allow.principal_id, Some(agent_id));
    assert_eq!(allow.actor_id, Some(delegator_id));
    assert_eq!(allow.delegation_id, Some(delegation_id));

    // The agent owns but the delegator does not: denied — ownership never
    // follows the agent's own identity.
    owners.set(env, vec![agent_id]);
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &agent_minter.token,
            &subject,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("the agent's own ownership must not count");
    };
    assert!(
        reason.contains("no policy permits"),
        "the delegator is the compared owner: {reason}"
    );

    test.stop().await;

    // --- no resolver: the owner arm is dead, fail closed ----------------------
    let kind_nr = "envownr";
    let audit_nr = FanoutAudit::new(bus.clone(), "test-service");
    let no_resolver = build_ownership_guard(
        &stack,
        kind_nr,
        "svc-owners-nr",
        None,
        audit_nr,
        bus.clone(),
    )?;
    let subject_nr = command_subject("sandbox", Version::V0, kind_nr, env.to_string(), "exec")?;
    let envelope = exec_envelope(Uuid::now_v7());
    let proof = stack
        .mint_proof(
            &publisher_token,
            &subject_nr,
            &payload_hash(&serde_json::to_vec(&envelope)?),
            None,
        )
        .await?;
    let reply = send_command(&bus, &subject_nr, &envelope, Some(&proof)).await?;
    let CommandReply {
        outcome: command::CommandOutcome::Err(reason),
        ..
    } = reply
    else {
        panic!("without a resolver the owner arm cannot fire");
    };
    assert!(
        reason.contains("no policy permits"),
        "the owner arm stays dead without a resolver: {reason}"
    );
    assert_eq!(no_resolver.executions.load(Ordering::SeqCst), 0);
    no_resolver.stop().await;

    stack.iam_server.abort();
    Ok(())
}

/// A handler returning `TransientCommandError` leaves the reservation
/// `Pending` (never a recorded Final `Err`), audits the transient failure,
/// and lets a reclaimed redelivery succeed — while an ordinary domain error
/// is still recorded as Final.
#[tokio::test]
async fn transient_handler_error_is_not_recorded_as_final_and_recovers() -> TestResult {
    use aioverload_events::command_guard::{CommandFlow, TransientCommandError};

    let stack = boot_stack().await?;
    let kind = "envtrans";
    let bus = EventBus::connect(stack.nats_url.as_str()).await?;
    let audit = FanoutAudit::new(bus.clone(), "test-service");
    let store = Arc::new(InMemoryStore::default());
    let guard = CommandGuard::new(
        CommandRegistry::new(contracts(kind))?,
        Arc::new(IamProofVerifier {
            verifier: TokenVerifier::from_public_key(&stack.public_key)?,
        }),
        Arc::new(IamDelegationSource {
            base: stack.iam_base.clone(),
            token: stack.admin_token.clone(),
        }),
        Arc::new(cedar_authorizer(kind)?),
        audit.clone(),
        store.clone(),
        "test-service",
    );

    let (publisher_id, api_key) = stack
        .create_machine("launcher-transient", &["events.sandbox"])
        .await?;
    let (publisher_token, _) = stack.exchange(json!({ "api_key": api_key })).await?;
    let minter = IamProofMinter {
        base: stack.iam_base.clone(),
        token: publisher_token,
    };
    let subject = command_subject(
        "sandbox",
        Version::V0,
        kind,
        Uuid::now_v7().to_string(),
        "exec",
    )?;
    let envelope = exec_envelope(Uuid::now_v7());
    let command_id = envelope.id;
    let payload = serde_json::to_vec(&envelope)?;
    let proof = minter.mint(&subject, &payload_hash(&payload)).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(command::PROOF_HEADER, proof.as_str());

    let transient = guard
        .process(
            &subject.to_string(),
            Some(&headers),
            &payload,
            &|_request: CommandRequest<ExecCommand>| async move {
                Err::<ExecResponse, Box<dyn std::error::Error + Send + Sync>>(Box::new(
                    TransientCommandError("the workflow engine is unavailable".to_string()),
                ))
            },
        )
        .await;
    assert!(
        matches!(transient, CommandFlow::Transient(_)),
        "a transient handler failure returns CommandFlow::Transient"
    );
    assert!(
        matches!(
            store
                .entries
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&command_id),
            Some(StoreEntry::Pending(_))
        ),
        "the reservation stays Pending, never Completed"
    );
    assert!(audit.events().iter().any(|event| {
        event.command_id == Some(command_id)
            && event.kind == CommandAuditKind::Deny
            && event.reason.contains("transient failure")
            && event.reason.contains("the workflow engine is unavailable")
    }));

    // Reclaim the expired reservation and re-deliver the SAME envelope.
    store
        .entries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(
            command_id,
            StoreEntry::Pending(std::time::Instant::now() - Duration::from_secs(60)),
        );
    let proof = minter.mint(&subject, &payload_hash(&payload)).await?;
    headers.insert(command::PROOF_HEADER, proof.as_str());
    let executions = AtomicUsize::new(0);
    let recovered = guard
        .process(
            &subject.to_string(),
            Some(&headers),
            &payload,
            &|request: CommandRequest<ExecCommand>| {
                executions.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(ExecResponse {
                        output: format!("ran {}", request.envelope.payload.command),
                        executed_by: request.principal.id,
                    })
                }
            },
        )
        .await;
    assert!(matches!(recovered, CommandFlow::Final(_)));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    match store
        .entries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&command_id)
    {
        Some(StoreEntry::Completed(bytes)) => {
            let reply: CommandReply<ExecResponse> = serde_json::from_slice(bytes)?;
            assert_eq!(
                reply.outcome,
                CommandOutcome::Ok(ExecResponse {
                    output: "ran pytest -q".to_string(),
                    executed_by: publisher_id,
                })
            );
        }
        _ => panic!("the recovered delivery must complete the reservation"),
    }

    // An ordinary domain refusal is still a Final recorded outcome.
    let final_subject = command_subject(
        "sandbox",
        Version::V0,
        kind,
        Uuid::now_v7().to_string(),
        "exec",
    )?;
    let final_envelope = exec_envelope(Uuid::now_v7());
    let final_payload = serde_json::to_vec(&final_envelope)?;
    let final_proof = minter
        .mint(&final_subject, &payload_hash(&final_payload))
        .await?;
    headers.insert(command::PROOF_HEADER, final_proof.as_str());
    let refused = guard
        .process(
            &final_subject.to_string(),
            Some(&headers),
            &final_payload,
            &|_request: CommandRequest<ExecCommand>| async move {
                Err::<ExecResponse, Box<dyn std::error::Error + Send + Sync>>(
                    "the request is invalid".into(),
                )
            },
        )
        .await;
    assert!(matches!(refused, CommandFlow::Final(_)));
    assert!(matches!(
        store
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&final_envelope.id),
        Some(StoreEntry::Completed(_))
    ));
    Ok(())
}
