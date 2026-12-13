#![allow(dead_code)]

//! The workitems acceptance stack (ADR-0025 §10): real Postgres and NATS in
//! containers (through bollard), the iam server in process, the REAL
//! workflows service composed in process, the REAL launcher/sandbox/harness
//! (the `integrated` module) for the story-refinement vertical, and the
//! workitems module composed in process (abortable and re-assembled on the
//! same stores). Only the model endpoint is simulated; no live Jira.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::token::TokenAuthority;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::sleep;
use uuid::Uuid;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub mod integrated;

/// The simulated GitHub of the factory vertical (ADR-0026 §9) — the ONE
/// simulator, shared from the connectors' test support by path so the two
/// suites can never drift apart. The vendor API is the only doubled
/// external service beside the model endpoint.
#[path = "../../../aioverload-connectors/tests/support/github_sim.rs"]
pub mod github_sim;

// ---------------------------------------------------------------------------
// Containers through bollard (the org's precedent — no testcontainers).
// ---------------------------------------------------------------------------

/// One running container.
pub struct Container {
    /// The container name.
    pub name: String,
    /// The published port, as text.
    pub port: String,
}

impl Container {
    /// Stops and removes the container, its anonymous volumes with it (the
    /// postgres image declares one per container). Nothing started through
    /// this module mounts named volumes or binds — `start_container` sets
    /// only port bindings — so `v` reaches exactly the anonymous ones.
    pub async fn remove(self, docker: &bollard::Docker) {
        let _ = docker.stop_container(&self.name, None).await;
        let _ = docker
            .remove_container(
                &self.name,
                Some(
                    bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                        .v(true)
                        .build(),
                ),
            )
            .await;
    }
}

/// Connects to the local Docker daemon.
pub async fn docker() -> TestResult<bollard::Docker> {
    Ok(bollard::Docker::connect_with_local_defaults()?)
}

/// Starts one image with one published container port, bound to 127.0.0.1 on
/// an ephemeral host port.
pub async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> TestResult<Container> {
    use bollard::models::{ContainerCreateBody, HostConfig, PortBinding};
    use futures::StreamExt;
    let options = bollard::query_parameters::CreateContainerOptionsBuilder::default()
        .name(name)
        .build();
    let config = ContainerCreateBody {
        image: Some(image.into()),
        env: Some(env),
        cmd: (!cmd.is_empty()).then_some(cmd),
        host_config: Some(HostConfig {
            port_bindings: Some(
                std::iter::once((
                    container_port.to_string(),
                    Some(vec![PortBinding {
                        host_ip: Some("127.0.0.1".into()),
                        host_port: None,
                    }]),
                ))
                .collect(),
            ),
            ..HostConfig::default()
        }),
        ..ContainerCreateBody::default()
    };
    // Create first; the pull runs only when Docker reports the image missing
    // (404), then the create is retried once — the testcontainers pattern.
    match docker
        .create_container(Some(options.clone()), config.clone())
        .await
    {
        Ok(_) => {}
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => {
            let mut pull = docker.create_image(
                Some(
                    bollard::query_parameters::CreateImageOptionsBuilder::default()
                        .from_image(image)
                        .build(),
                ),
                None,
                None,
            );
            while let Some(progress) = pull.next().await {
                progress.map_err(|e| format!("pulling {image} failed: {e}"))?;
            }
            docker
                .create_container(Some(options), config)
                .await
                .map_err(|e| format!("creating {name} failed: {e}"))?;
        }
        Err(error) => return Err(format!("creating {name} failed: {error}").into()),
    }
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting {name} failed: {e}"))?;
    let inspect = docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting {name} failed: {e}"))?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        return Err(
            format!("the {name} container published no host port for {container_port}").into(),
        );
    }
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

// ---------------------------------------------------------------------------
// The shared stack: containers, iam in process, the workflows service.
// ---------------------------------------------------------------------------

/// The shared stack.
pub struct Stack {
    /// The Docker client.
    pub docker: bollard::Docker,
    /// The Postgres container.
    pub postgres: Container,
    /// The NATS container.
    pub nats: Container,
    /// The NATS URL.
    pub nats_url: String,
    /// The workitems database URL.
    pub db_url: String,
    /// The workflows database URL.
    pub workflows_db_url: String,
    /// The iam API base URL.
    pub iam_base: String,
    /// The org-admin token.
    pub admin_token: String,
    /// The platform token public key.
    pub public_key: String,
    /// The pool over the workitems database.
    pub pool: PgPool,
    /// The bus.
    pub bus: EventBus,
    /// The iam app state.
    pub iam_state: Arc<aioverload_iam_server::state::AppState>,
    /// The iam server task.
    pub _iam_server: tokio::task::JoinHandle<TestResult<()>>,
    /// The worker's outbox relay draining `iam_outbox` to `IAM_AUDIT`.
    _iam_relay: RelayGuard,
    /// Keeps the relay's shutdown channel open until the stack drops.
    _iam_relay_stop: tokio::sync::watch::Sender<bool>,
}

/// Aborts a background relay when its owning test stack drops (without
/// putting a `Drop` impl on `Stack` itself, whose `teardown` moves fields).
pub struct RelayGuard(tokio::task::JoinHandle<()>);

impl Drop for RelayGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Stack {
    /// Exchanges credentials for a real token through iam's own door.
    pub async fn exchange(&self, body: Value) -> TestResult<(String, Uuid)> {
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
            body["token"].as_str().expect("a token").to_string(),
            body["principal_id"].as_str().expect("an id").parse()?,
        ))
    }

    /// Creates a human principal with a password and returns its token and id.
    pub async fn create_human(&self, name: &str, password: &str) -> TestResult<(String, Uuid)> {
        let hash = self.iam_state.hasher.hash(password)?;
        let id = Uuid::now_v7();
        self.iam_state
            .store
            .create_principal(id, "human", name, false, Some(&hash), None)
            .await?;
        self.exchange(json!({ "username": name, "password": password }))
            .await
    }

    /// Creates a machine principal with an API key and returns its token and id.
    pub async fn create_machine(&self, name: &str, scopes: &[&str]) -> TestResult<(String, Uuid)> {
        let http = reqwest::Client::new();
        let response = http
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin_token)
            .json(&json!({ "kind": "machine", "name": name, "scopes": scopes }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the machine creation failed: {}", response.text().await?).into());
        }
        let id: Uuid = response.json::<Value>().await?["id"]
            .as_str()
            .expect("an id")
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
        let api_key = response.json::<Value>().await?["plaintext"]
            .as_str()
            .expect("a key")
            .to_string();
        let (token, _) = self.exchange(json!({ "api_key": api_key })).await?;
        Ok((token, id))
    }

    /// Creates an agent principal with a delegation from a delegator, and
    /// returns the agent's token, id and the delegation id. iam's delegation
    /// door mints the agent itself and requires the delegator to hold a
    /// strict superset of the delegated scopes, so the missing scopes are
    /// granted first (the delegated scopes are irrelevant to the workitems
    /// validation — it checks the parties and the state, not the scopes).
    pub async fn create_agent_with_delegation(
        &self,
        name: &str,
        delegator_token: &str,
        scopes: &[&str],
    ) -> TestResult<(String, Uuid, Uuid)> {
        let claims = aioverload_iam::token::TokenVerifier::from_public_key(&self.public_key)?
            .verify(delegator_token)?;
        let mut held: Vec<String> = scopes.iter().map(|scope| scope.to_string()).collect();
        held.push("events.run".to_string());
        held.sort();
        held.dedup();
        self.iam_state
            .store
            .grant_scopes(claims.subject, &held)
            .await?;
        let response = reqwest::Client::new()
            .post(format!("{}/v0/delegations", self.iam_base))
            .bearer_auth(delegator_token)
            .json(&json!({ "agent_name": name, "scopes": scopes, "ttl_seconds": 3600 }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the delegation failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        Ok((
            body["token"].as_str().expect("an agent token").to_string(),
            body["agent_id"].as_str().expect("an agent id").parse()?,
            body["delegation_id"]
                .as_str()
                .expect("a delegation id")
                .parse()?,
        ))
    }

    /// Queries iam's own audit trail, polling until at least one matching
    /// entry is persisted.
    pub async fn audit_entries(&self, action: &str, principal_id: Uuid) -> TestResult<Vec<Value>> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let response = reqwest::Client::new()
                .get(format!("{}/v0/audit", self.iam_base))
                .bearer_auth(&self.admin_token)
                .query(&[
                    ("action", action.to_string()),
                    ("principal_id", principal_id.to_string()),
                ])
                .send()
                .await?;
            if response.status().is_success() {
                let body: Value = response.json().await?;
                let entries = body["entries"].as_array().cloned().unwrap_or_default();
                if !entries.is_empty() {
                    return Ok(entries);
                }
            }
            if attempt > 50 {
                return Err(format!("no audit entries for `{action}` by `{principal_id}`").into());
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    /// Tears the stack down (containers).
    pub async fn teardown(self) {
        self.postgres.remove(&self.docker).await;
        self.nats.remove(&self.docker).await;
    }
}

/// Boots the containers and iam (without the services — each test boots them).
pub async fn boot_base() -> TestResult<Stack> {
    let docker = docker().await?;
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let postgres = start_container(
        &docker,
        &format!("workitems-test-pg-{suffix}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let nats = start_container(
        &docker,
        &format!("workitems-test-nats-{suffix}"),
        "nats:2-alpine",
        "4222/tcp",
        vec![],
        vec!["-js".to_string()],
    )
    .await?;
    let admin_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.port
    );
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);

    let admin_pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match sqlx::PgPool::connect(&admin_url).await {
                Ok(pool) => {
                    if sqlx::query("SELECT 1").execute(&pool).await.is_ok() {
                        break pool;
                    }
                }
                Err(_) if attempt < 60 => {}
                Err(e) => return Err(format!("connecting to the test Postgres failed: {e}").into()),
            }
            if attempt >= 60 {
                return Err("the test Postgres never became ready".into());
            }
            sleep(Duration::from_millis(500)).await;
        }
    };
    sqlx::query("CREATE DATABASE iam")
        .execute(&admin_pool)
        .await?;
    sqlx::query("CREATE DATABASE workitems")
        .execute(&admin_pool)
        .await?;
    sqlx::query("CREATE DATABASE workflows")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let base = admin_url.trim_end_matches("/postgres");
    let iam_db_url = format!("{base}/iam");
    let db_url = format!("{base}/workitems");
    let workflows_db_url = format!("{base}/workflows");

    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, ServerAudit};

    let pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match aioverload_iam_server::db::connect(&iam_db_url).await {
                Ok(pool) => break pool,
                Err(_not_ready_yet) if attempt < 30 => sleep(Duration::from_millis(500)).await,
                Err(e) => return Err(format!("connecting to the test Postgres failed: {e}").into()),
            }
        }
    };
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool.clone());

    let authority = TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = iam_db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 100;
    config.nats.url = Some(nats_url.clone());
    config.validate()?;

    let iam_bus = EventBus::connect(nats_url.as_str()).await?;
    let tokens = Arc::new(authority);
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(
        store.clone(),
        Some(AuditPublisher::new(iam_bus.clone(), "iam")),
    ));
    let state = Arc::new(IamState::new(
        config,
        store.pool().clone(),
        tokens.clone(),
        policies,
        audit,
        None,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    let admin_password = "workitems-test-admin".to_string();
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
        state
            .store
            .grant_scopes(id, &["events.agent".to_string(), "events.run".to_string()])
            .await?;
    }
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    aioverload_events::outbox::ensure_events_stream(&iam_bus, "IAM_AUDIT", &["iam.v0.audit.>"])
        .await?;
    let (iam_relay_stop, iam_relay_stopping) = tokio::sync::watch::channel(false);
    let iam_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            state.store.clone(),
            iam_bus,
            "workitems-test-iam",
        )
        .with_poll_interval(Duration::from_millis(25)),
        iam_relay_stopping,
    );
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

    let bus = EventBus::connect(nats_url.as_str()).await?;
    let (admin_token, _) = {
        let response = reqwest::Client::new()
            .post(format!("{iam_base}/v0/tokens/exchange"))
            .json(&json!({ "username": "admin", "password": admin_password }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the admin exchange failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        (
            body["token"].as_str().expect("a token").to_string(),
            Uuid::nil(),
        )
    };

    let pool = sqlx::PgPool::connect(&db_url).await?;

    Ok(Stack {
        docker,
        postgres,
        nats,
        nats_url,
        db_url,
        workflows_db_url,
        iam_base,
        admin_token,
        public_key: signing_public,
        pool,
        bus,
        iam_state: state,
        _iam_server: iam_server,
        _iam_relay: RelayGuard(iam_relay),
        _iam_relay_stop: iam_relay_stop,
    })
}

// ---------------------------------------------------------------------------
// The REAL workflows service, composed in process from its library.
// ---------------------------------------------------------------------------

/// The composed workflows service.
pub struct WorkflowsService {
    /// The base URL of its HTTP face.
    pub base: String,
    /// The serve tasks.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Keeps the outbox relay's shutdown channel open until drop.
    _relay_stop: tokio::sync::watch::Sender<bool>,
}

impl WorkflowsService {
    /// Boots the workflows service against the stack, with the launcher read
    /// URL the agent step reconciles against.
    pub async fn boot(stack: &Stack, service_token: &str, launcher_url: &str) -> TestResult<Self> {
        Self::boot_with(
            &stack.workflows_db_url,
            &stack.nats_url,
            &stack.iam_base,
            &stack.public_key,
            stack.bus.clone(),
            service_token,
            launcher_url,
        )
        .await
    }

    /// Boots the workflows service over explicit coordinates (the integrated
    /// stack is not a [`Stack`]).
    pub async fn boot_with(
        workflows_db_url: &str,
        nats_url: &str,
        iam_base: &str,
        public_key: &str,
        bus: EventBus,
        service_token: &str,
        launcher_url: &str,
    ) -> TestResult<Self> {
        use aioverload_workflows::commands;
        use aioverload_workflows::config::WorkflowsConfig;
        use aioverload_workflows::engine::{Engine, EngineConfig};
        use aioverload_workflows::guard;
        use aioverload_workflows::http::AppState;
        use aioverload_workflows::interpreter::InterpreterDeps;
        use aioverload_workflows::ops::Ops;
        use aioverload_workflows::store::Store;

        let mut config = WorkflowsConfig::default();
        config.db.url = workflows_db_url.to_string();
        config.events.nats_url = Some(nats_url.to_string());
        config.guard.iam_url = iam_base.to_string();
        config.guard.token_public_key = public_key.to_string();
        config.iam.service_token = Some(service_token.to_string());
        config.launcher.url = launcher_url.to_string();
        config.guard.iam_connect_timeout_ms = 10_000;
        config.guard.iam_timeout_ms = 15_000;
        config.validate()?;
        aioverload_workflows::openapi::check()?;

        let store = Store::connect_and_migrate(&config.db.url, Duration::from_secs(30)).await?;

        let (schema, policies) = guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
        let audit: Arc<dyn aioverload_iam::audit::AuditSink> =
            Arc::new(AuditPublisher::new(bus.clone(), "workflows-service"));
        let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
        let read_timeouts = (
            Duration::from_millis(config.guard.iam_connect_timeout_ms),
            Duration::from_millis(config.guard.iam_timeout_ms),
        );
        let principals = guard::IamPrincipalSource::new(
            &config.guard.iam_url,
            read_timeouts.0,
            read_timeouts.1,
        )?;
        let delegations = guard::IamDelegationSource::new(
            &config.guard.iam_url,
            read_timeouts.0,
            read_timeouts.1,
        )?;
        let command_delegations = guard::IamDelegationSource::new(
            &config.guard.iam_url,
            read_timeouts.0,
            read_timeouts.1,
        )?;
        let owners = Arc::new(commands::WorkflowOwners::new(store.clone()));
        let guard_state = Arc::new(
            guard::GuardState::new(
                aioverload_workflows::openapi::contracts()?,
                verifier.clone(),
                principals,
                delegations,
                authorizer.clone(),
                audit,
                Vec::new(),
            )
            .attributes(Some(owners.clone())),
        );

        let minter = Arc::new(commands::IamProofMinter::new(
            &config.guard.iam_url,
            service_token.to_string(),
        )?);
        let deps = Arc::new(InterpreterDeps {
            bus: bus.clone(),
            minter,
            launcher: aioverload_workflows::effects::LauncherReader::new(
                &config.launcher.url,
                service_token.to_string(),
            ),
            store: store.clone(),
        });
        let engine = Engine::boot(
            &EngineConfig {
                app_name: config.engine.app_name.clone(),
                app_version: config.engine.app_version.clone(),
                database_url: config.db.url.clone(),
                replica: config.replica.clone(),
            },
            deps.clone(),
        )
        .await?;

        bus.jetstream()
            .get_or_create_stream(
                &aioverload_events::stream::StreamSpec::new(
                    aioverload_workflows::effects::EFFECTS_STREAM,
                    vec![aioverload_events::subject::SubjectFilter::new(
                        aioverload_workflows::effects::EFFECTS_SUBJECTS,
                    )?],
                )
                .with_retention(aioverload_events::stream::Retention::Limits),
            )
            .await?;

        let ops = Ops::new(store.clone(), engine, deps);
        let command_guard = Arc::new(commands::assemble_guard(
            guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
            command_delegations,
            authorizer.clone(),
            Arc::new(AuditPublisher::new(bus.clone(), "workflows-service")),
            store.clone(),
            commands::ReplyPublisher::new(bus.clone(), "workflows-service"),
            "workflows-service",
        ));
        let handler = Arc::new(commands::CommandHandler::new(ops.clone(), store.clone()));
        let command_task = commands::serve_durable(
            command_guard,
            handler,
            bus.clone(),
            &config.commands.stream,
            &config.commands.durable,
        )
        .await?;

        let commands: Arc<dyn aioverload_workflows::commands::WorkflowCommandPort> = ops.clone();
        let state = Arc::new(AppState::new(ops, store.clone(), commands));
        let router = aioverload_workflows::http::router(state, guard_state, false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let http_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        aioverload_events::outbox::ensure_events_stream(
            &bus,
            "WORKFLOWS_EVENTS",
            &[
                "workflows.v0.execution.started",
                "workflows.v0.execution.completed",
            ],
        )
        .await?;
        let (relay_stop, relay_stopping) = tokio::sync::watch::channel(false);
        let relay_task = aioverload_events::outbox::spawn_relay(
            aioverload_events::outbox::OutboxRelay::new(
                store.clone(),
                bus.clone(),
                "workitems-test-workflows",
            )
            .with_poll_interval(Duration::from_millis(25)),
            relay_stopping,
        );

        Ok(WorkflowsService {
            base: format!("http://{addr}"),
            tasks: vec![command_task, http_task, relay_task],
            _relay_stop: relay_stop,
        })
    }
}

impl Drop for WorkflowsService {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// The workitems module: composed in process over the real bootstrap, killed
// and restarted by the scenarios (abort semantics over the durable stores).
// ---------------------------------------------------------------------------

static LOG_SINKS: Mutex<Vec<std::sync::Weak<Mutex<String>>>> = Mutex::new(Vec::new());
static LOG_INIT: std::sync::Once = std::sync::Once::new();

#[derive(Clone)]
struct BroadcastWriter;

struct BroadcastGuard;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BroadcastWriter {
    type Writer = BroadcastGuard;
    fn make_writer(&'a self) -> Self::Writer {
        BroadcastGuard
    }
}

impl std::io::Write for BroadcastGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let mut sinks = LOG_SINKS.lock().unwrap_or_else(|p| p.into_inner());
        sinks.retain(|sink| {
            if let Some(buffer) = sink.upgrade() {
                buffer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push_str(&text);
                true
            } else {
                false
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Registers a log buffer for the in-process modules' `tracing` output.
pub fn install_log_capture() -> Arc<Mutex<String>> {
    let buffer = Arc::new(Mutex::new(String::new()));
    LOG_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(BroadcastWriter)
            .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
            .try_init();
    });
    LOG_SINKS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Arc::downgrade(&buffer));
    buffer
}

/// The composed workitems module (guarded HTTP face, command/action
/// consumers and reconciler).
pub struct WorkitemsProc {
    workers: Option<aioverload_workitems::bootstrap::WorkitemsWorkers>,
    http_task: tokio::task::JoinHandle<()>,
    /// The base URL of its HTTP face.
    pub base: String,
    /// The captured log buffer, for diagnostics and the secret scan.
    stderr: Arc<Mutex<String>>,
}

impl WorkitemsProc {
    /// Boots the module against the stack and waits for its health probe.
    pub async fn spawn(
        stack: &Stack,
        service_token: &str,
        workflows_url: &str,
    ) -> TestResult<Self> {
        Self::spawn_with(
            &stack.db_url,
            &stack.nats_url,
            &stack.iam_base,
            &stack.public_key,
            workflows_url,
            service_token,
        )
        .await
    }

    /// Boots the module over explicit coordinates (the integrated stack is
    /// not a [`Stack`]) and waits for its health probe.
    pub async fn spawn_with(
        db_url: &str,
        nats_url: &str,
        iam_base: &str,
        public_key: &str,
        workflows_url: &str,
        service_token: &str,
    ) -> TestResult<Self> {
        use aioverload_workitems::bootstrap::WorkitemsModule;
        use aioverload_workitems::config::WorkitemsConfig;

        let mut config = WorkitemsConfig::default();
        config.db.url = db_url.to_string();
        config.events.nats_url = Some(nats_url.to_string());
        config.guard.iam_url = iam_base.to_string();
        config.guard.token_public_key = public_key.to_string();
        config.iam.service_token = Some(service_token.to_string());
        config.workflows.url = workflows_url.to_string();
        config.reconcile.interval_secs = 2;

        let stderr = install_log_capture();
        let bus = EventBus::connect(nats_url).await?;
        let flow = WorkitemsModule::jetstream_flow(&config, &bus, true)?;
        let module = WorkitemsModule::assemble(config, true, flow).await?;
        let router = module.router(false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let http_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let workers = module.start_workers().await?;
        let service = WorkitemsProc {
            workers: Some(workers),
            http_task,
            base: format!("http://{addr}"),
            stderr,
        };
        service.wait_healthy().await.map_err(|e| {
            let logs = service.logs();
            format!("{e}; the service logs:\n{logs}")
        })?;
        Ok(service)
    }

    /// Polls a guarded route until the service answers (a 401 from the IAM
    /// guard proves the HTTP face is serving).
    async fn wait_healthy(&self) -> TestResult<()> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            if let Ok(response) = reqwest::Client::new()
                .get(format!("{}/v0/projects", self.base))
                .send()
                .await
                && response.status() == reqwest::StatusCode::UNAUTHORIZED
            {
                return Ok(());
            }
            if attempt > 100 {
                return Err("the service never became healthy".into());
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    /// The captured logs, for diagnostics and the secret scan.
    pub fn logs(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Aborts the consumers, reconciler and HTTP face immediately.
    pub async fn kill(&mut self) {
        self.http_task.abort();
        if let Some(workers) = self.workers.take() {
            workers.shutdown().await;
        }
    }
}

impl Drop for WorkitemsProc {
    fn drop(&mut self) {
        self.http_task.abort();
        // dropping the workers closes their shutdown watch senders, which
        // stops the reconciler and outbox relay at their next yield point
        drop(self.workers.take());
    }
}

// ---------------------------------------------------------------------------
// An authenticated HTTP client.
// ---------------------------------------------------------------------------

/// An authenticated HTTP client for one token.
pub struct Api {
    /// The base URL.
    base: String,
    /// The bearer token.
    token: String,
    /// The client.
    http: reqwest::Client,
}

impl Api {
    /// A client for the service at `base` with `token`.
    pub fn new(base: &str, token: &str) -> Self {
        Api {
            base: base.to_string(),
            token: token.to_string(),
            http: reqwest::Client::new(),
        }
    }

    /// GET with the token; returns (status, body).
    pub async fn get(&self, path: &str) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    /// POST with the token; returns (status, body).
    pub async fn post(&self, path: &str, body: &Value) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }
}

// ---------------------------------------------------------------------------
// The workitems NATS command face, driven by the tests.
// ---------------------------------------------------------------------------

/// Publishes a command on the workitems NATS face and awaits its reply.
pub async fn nats_command(
    stack: &Stack,
    caller_token: &str,
    item_id: Uuid,
    verb: &str,
    payload: Value,
) -> TestResult<Value> {
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload);
    nats_command_envelope(
        &stack.bus,
        &stack.iam_base,
        caller_token,
        item_id,
        verb,
        envelope,
    )
    .await
}

/// Publishes one command envelope on the workitems NATS face and awaits its
/// reply — the envelope carries the command id, so publishing the SAME
/// envelope twice exercises the journal's replay. Takes the bus and the iam
/// base directly so both the domain and the integrated stacks can drive it.
pub async fn nats_command_envelope(
    bus: &aioverload_events::EventBus,
    iam_base: &str,
    caller_token: &str,
    item_id: Uuid,
    verb: &str,
    envelope: aioverload_events::events::EventEnvelope<Value>,
) -> TestResult<Value> {
    let subject = aioverload_workitems::commands::item_command_subject(item_id, verb)?;
    let command_id = envelope.id;
    let reply_subject = format!("workitems.v0.item.{item_id}.evt.reply");
    let mut replies = bus.client().subscribe(reply_subject).await?;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/command-proofs"))
        .bearer_auth(caller_token)
        .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the proof mint failed: {}", response.text().await?).into());
    }
    let proof = response.json::<Value>().await?["proof"]
        .as_str()
        .expect("a proof")
        .to_string();
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("x-aioverload-publisher-proof", proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    bus.jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| "the command reply timed out".to_string())?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply_envelope: aioverload_events::events::EventEnvelope<Value> =
        serde_json::from_slice(&reply.payload)?;
    Ok(reply_envelope.payload["outcome"].clone())
}

/// Publishes one command envelope on ANY guarded NATS command subject and
/// awaits its correlated reply on `reply_subject` — the generic driver of
/// the workflows/launcher faces (the factory vertical's envelope-duplication
/// and staged-cancel proofs). The proof is minted through iam's own
/// `POST /v0/command-proofs` as `caller_token`.
pub async fn guarded_command_envelope(
    bus: &aioverload_events::EventBus,
    iam_base: &str,
    caller_token: &str,
    subject: &aioverload_events::subject::Subject,
    reply_subject: &str,
    envelope: aioverload_events::events::EventEnvelope<Value>,
) -> TestResult<Value> {
    let command_id = envelope.id;
    let mut replies = bus.client().subscribe(reply_subject.to_string()).await?;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/command-proofs"))
        .bearer_auth(caller_token)
        .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the proof mint failed: {}", response.text().await?).into());
    }
    let proof = response.json::<Value>().await?["proof"]
        .as_str()
        .expect("a proof")
        .to_string();
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("x-aioverload-publisher-proof", proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    bus.jetstream()
        .publish_with_headers(subject, headers, payload_bytes)
        .await?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| "the command reply timed out".to_string())?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply_envelope: aioverload_events::events::EventEnvelope<Value> =
        serde_json::from_slice(&reply.payload)?;
    Ok(reply_envelope.payload)
}
