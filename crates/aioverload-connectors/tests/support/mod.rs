#![allow(dead_code)]

//! The connector acceptance stack (ADR-0023 §5): real Postgres and NATS in
//! containers (through bollard — the org's precedent, no testcontainers),
//! the iam server in process, the REAL workflows service composed in process
//! from its published library (the generic segmented subjects, templating
//! and launcher-output capture), the github-connector module composed in
//! process (abortable and re-assembled on the same stores), the launcher
//! behind a double (the NATS create + completion)
//! with an HTTP read stub, and the simulated GitHub — the only doubled
//! external service. Everything around the vendor API is the
//! production-real platform: transport, guard, Cedar, proofs, audit,
//! journals, the engine.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::token::TokenAuthority;
use aioverload_shared::tracing;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::sleep;
use uuid::Uuid;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
    /// Stops and removes the container.
    pub async fn remove(self, docker: &bollard::Docker) {
        let _ = docker.stop_container(&self.name, None).await;
        let _ = docker
            .remove_container(
                &self.name,
                Some(
                    bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                        .force(true)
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

/// Starts one image with one published container port, bound to 127.0.0.1
/// on an ephemeral host port. `cmd` overrides the image's command when
/// non-empty (the NATS server needs `-js` for JetStream).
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

/// The object store of the snapshot/publish hand-off tests (ADR-0026 §3):
/// a real SeaweedFS container — the platform's default backend — with the
/// test bucket created, plus a client for the assertions.
pub struct TestObjects {
    /// The container, for the teardown.
    pub container: Container,
    /// The S3 endpoint (`http://127.0.0.1:<port>`).
    pub endpoint: String,
    /// The bucket.
    pub bucket: String,
    /// The client the assertions read through.
    pub client: Arc<dyn aioverload_shared::object_store::ObjectStore>,
}

/// Boots the SeaweedFS container and creates the test bucket (SeaweedFS
/// does not auto-create buckets on object puts).
pub async fn boot_test_objects(docker: &bollard::Docker, suffix: &str) -> TestResult<TestObjects> {
    let container = start_container(
        docker,
        &format!("connectors-test-s3-{suffix}"),
        "chrislusf/seaweedfs:4.54",
        "8333/tcp",
        vec![],
        vec![
            "server".to_string(),
            "-dir=/data".to_string(),
            "-s3".to_string(),
            "-s3.port=8333".to_string(),
        ],
    )
    .await?;
    let endpoint = format!("http://127.0.0.1:{}", container.port);
    let bucket = "artifacts".to_string();
    // the container answers before it serves: poll the bucket creation
    let mut attempt = 0;
    loop {
        attempt += 1;
        let created = reqwest::Client::new()
            .put(format!("{endpoint}/{bucket}"))
            .send()
            .await;
        if let Ok(response) = &created
            && response.status().is_success()
        {
            break;
        }
        if attempt > 60 {
            return Err(format!(
                "the SeaweedFS bucket was never created: {:?}",
                created.map(|r| r.status())
            )
            .into());
        }
        sleep(Duration::from_millis(500)).await;
    }
    let config = aioverload_shared::objects::ObjectStorageConfig {
        endpoint: Some(endpoint.clone()),
        bucket: bucket.clone(),
        region: None,
        access_key_id: "test-key-id".to_string(),
        secret_access_key: "test-s3-secret".to_string(),
        allow_http: true,
        sse_kms_key_id: None,
    };
    let client: Arc<dyn aioverload_shared::object_store::ObjectStore> = Arc::new(config.client()?);
    Ok(TestObjects {
        container,
        endpoint,
        bucket,
        client,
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
    /// The workflows database URL.
    pub db_url: String,
    /// The connector database URL (the ADR's +1 database per connector).
    pub connectors_db_url: String,
    /// The iam API base URL.
    pub iam_base: String,
    /// The org-admin token.
    pub admin_token: String,
    /// The platform token public key.
    pub public_key: String,
    /// The pool over the workflows database.
    pub pool: PgPool,
    /// The pool over the connector database (the ledger and journal
    /// assertions).
    pub connectors_pool: PgPool,
    /// The bus.
    pub bus: EventBus,
    /// The iam app state, for principal administration.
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

    /// Queries iam's own audit trail, polling until the asynchronous trail
    /// subscriber has persisted at least one matching entry.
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

/// Boots the containers and iam (without the workflows service — each test
/// boots it with its own launcher read URL).
pub async fn boot_base() -> TestResult<Stack> {
    let docker = docker().await?;
    // the random tail of a v7 UUID (the prefix is timestamp-derived and
    // would collide across tests in the same window)
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let postgres = start_container(
        &docker,
        &format!("connectors-test-pg-{suffix}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let nats = start_container(
        &docker,
        &format!("connectors-test-nats-{suffix}"),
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

    // One database per service: iam's migrations and the services' both
    // number from 0001, so one `_sqlx_migrations` history cannot hold both.
    // Postgres resets connections until it is ready — poll.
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
                Err(_) if attempt < 60 => {
                    sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    return Err(format!("connecting to the test Postgres failed: {e}").into());
                }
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
    sqlx::query("CREATE DATABASE workflows")
        .execute(&admin_pool)
        .await?;
    sqlx::query("CREATE DATABASE connectors")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let base = admin_url.trim_end_matches("/postgres");
    let iam_db_url = format!("{base}/iam");
    let db_url = format!("{base}/workflows");
    let connectors_db_url = format!("{base}/connectors");

    // iam in process (the workflows tests' composition).
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, ServerAudit};

    let pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match aioverload_iam_server::db::connect(&iam_db_url).await {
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

    let admin_password = "connectors-test-admin".to_string();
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
    aioverload_events::outbox::ensure_events_stream(&iam_bus, "IAM_AUDIT", &["iam.v0.audit.>"])
        .await?;
    let (iam_relay_stop, iam_relay_stopping) = tokio::sync::watch::channel(false);
    let iam_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            state.store.clone(),
            iam_bus,
            "connectors-test-iam",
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

    let workflows_pool = sqlx::PgPool::connect(&db_url).await?;
    let connectors_pool = sqlx::PgPool::connect(&connectors_db_url).await?;

    Ok(Stack {
        docker,
        postgres,
        nats,
        nats_url,
        db_url,
        connectors_db_url,
        iam_base,
        admin_token,
        public_key: signing_public,
        pool: workflows_pool,
        connectors_pool,
        bus,
        iam_state: state,
        _iam_server: iam_server,
        _iam_relay: RelayGuard(iam_relay),
        _iam_relay_stop: iam_relay_stop,
    })
}

// ---------------------------------------------------------------------------
// The REAL workflows service, composed in process from its published
// library (ADR-0023 §5) — the same boot order as its daemon.
// ---------------------------------------------------------------------------

/// The composed workflows service: the engine, the command face and the
/// HTTP face, all in process.
pub struct WorkflowsService {
    /// The base URL of its HTTP face.
    pub base: String,
    /// The serve tasks.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Keeps the outbox relay's shutdown channel open until drop.
    _relay_stop: tokio::sync::watch::Sender<bool>,
}

impl WorkflowsService {
    /// Boots the workflows service against the stack, with the launcher
    /// read URL the agent step reconciles and captures text against.
    pub async fn boot(stack: &Stack, service_token: &str, launcher_url: &str) -> TestResult<Self> {
        Self::boot_with(
            &stack.db_url,
            &stack.nats_url,
            &stack.iam_base,
            &stack.public_key,
            stack.bus.clone(),
            service_token,
            launcher_url,
        )
        .await
    }

    /// Boots the workflows service against explicit coordinates (a caller
    /// with its own datastores).
    pub async fn boot_with(
        db_url: &str,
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
        config.db.url = db_url.to_string();
        config.events.nats_url = Some(nats_url.to_string());
        config.guard.iam_url = iam_base.to_string();
        config.guard.token_public_key = public_key.to_string();
        config.iam.service_token = Some(service_token.to_string());
        config.launcher.url = launcher_url.to_string();
        // the test stack boots everything concurrently; the guard's iam
        // reads need the same generous timeouts the workflows tests use
        config.guard.iam_connect_timeout_ms = 10_000;
        config.guard.iam_timeout_ms = 15_000;
        config.validate()?;
        aioverload_workflows::openapi::check()?;

        let store = Store::connect_and_migrate(&config.db.url, Duration::from_secs(30)).await?;
        let bus = bus.clone();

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
                "connectors-test-workflows",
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
// The launcher double (the NATS run face) and the HTTP read stub — the
// established pattern: the terminal work is a double behind the real guard
// and journal; everything around it is production-real.
// ---------------------------------------------------------------------------

use aioverload_events::command::{
    BoxFuture, CommandBegin, CommandContract, CommandRegistry, CommandWho, IdempotencyStore,
};
use aioverload_events::command_guard::CommandGuard;
use aioverload_events::events::EventEnvelope;
use aioverload_events::stream::{ConsumerSpec, Retention, StreamSpec};
use aioverload_events::subject::{SubjectFilter, Version};
use aioverload_workflows::contracts::AgentRunCommand;

/// The doubles' journal table — a test artifact, clearly named.
async fn apply_double_schema(pool: &PgPool) -> TestResult<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS double_runs (
            run_id UUID NOT NULL PRIMARY KEY,
            command_id UUID NOT NULL,
            payload JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS double_journal (
            command_id UUID NOT NULL PRIMARY KEY,
            status TEXT NOT NULL,
            outcome BYTEA,
            reserved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            completed_at TIMESTAMPTZ
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// The double's idempotence store over the shared `double_journal` table.
pub struct DoubleJournal {
    /// The pool.
    pool: PgPool,
}

impl IdempotencyStore for DoubleJournal {
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, TestResult<CommandBegin>> {
        Box::pin(async move {
            let inserted = sqlx::query(
                "INSERT INTO double_journal (command_id, status) VALUES ($1, 'pending')
                 ON CONFLICT (command_id) DO NOTHING",
            )
            .bind(command_id)
            .execute(&self.pool)
            .await?
            .rows_affected();
            if inserted == 1 {
                return Ok(CommandBegin::Fresh);
            }
            let row: Option<(String, Option<Vec<u8>>)> =
                sqlx::query_as("SELECT status, outcome FROM double_journal WHERE command_id = $1")
                    .bind(command_id)
                    .fetch_optional(&self.pool)
                    .await?;
            Ok(match row {
                Some((status, outcome)) if status == "completed" => {
                    CommandBegin::Replay(outcome.unwrap_or_default())
                }
                _ => CommandBegin::InProgress,
            })
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE double_journal SET status = 'completed', outcome = $2, completed_at = now()
                 WHERE command_id = $1",
            )
            .bind(command_id)
            .bind(outcome)
            .execute(&self.pool)
            .await?;
            Ok(())
        })
    }
}

/// Assembles the launcher's double guard over the real iam ports and its
/// journal.
fn launcher_guard(
    public_key: &str,
    iam_base: &str,
    pool: PgPool,
    bus: EventBus,
    service: &str,
) -> TestResult<CommandGuard> {
    use aioverload_connectors::guard::{
        CedarCommandAuthorizer, CommandAuditBridge, IamCommandDelegations, IamProofVerifier,
    };
    let contracts = vec![CommandContract {
        domain: "launcher".to_string(),
        version: Version::V0,
        kind: "run".to_string(),
        connector: None,
        verb: "create".to_string(),
        action: "launcher.agents.create".to_string(),
        resource_kind: "LauncherRun".to_string(),
        who: CommandWho::default(),
    }];
    let route_contracts: Vec<aioverload_iam::guard::RouteContract> = contracts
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
                ..aioverload_iam::guard::Who::default()
            },
        })
        .collect();
    let generated = aioverload_iam::policy_gen::generate(&route_contracts)?;
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policies.reload(&generated.schema, &generated.policies)?;
    Ok(CommandGuard::new(
        CommandRegistry::new(contracts)?,
        Arc::new(IamProofVerifier::new(
            aioverload_iam::token::TokenVerifier::from_public_key(public_key)?,
        )),
        Arc::new(IamCommandDelegations::new(
            aioverload_connectors::guard::IamDelegationSource::new(
                iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
        )),
        Arc::new(CedarCommandAuthorizer::new(Arc::new(
            aioverload_iam::authorizer::Authorizer::new(policies),
        ))),
        Arc::new(CommandAuditBridge::new(
            Arc::new(AuditPublisher::new(bus, service)),
            service,
        )),
        Arc::new(DoubleJournal { pool }),
        service,
    ))
}

/// The launcher double: consumes `launcher.v0.run.*.cmd.create` behind the
/// real guard, records the run, replies on the correlated channel and
/// publishes the canonical `run.v0.completed`.
pub struct LauncherDouble {
    /// The pool.
    pool: PgPool,
    /// The bus.
    bus: EventBus,
    /// The serve tasks.
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl LauncherDouble {
    /// A double over the pool and the bus.
    pub fn new(pool: PgPool, bus: EventBus) -> Self {
        LauncherDouble {
            pool,
            bus,
            tasks: Mutex::new(Vec::new()),
        }
    }

    /// The recorded run payload for a run id, when created.
    pub async fn run_payload(&self, run_id: Uuid) -> TestResult<Option<Value>> {
        let row: Option<(Value,)> =
            sqlx::query_as("SELECT payload FROM double_runs WHERE run_id = $1")
                .bind(run_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(payload,)| payload))
    }

    /// Spawns the double's serve loops.
    pub async fn spawn(&self, public_key: &str, iam_base: &str) -> TestResult<()> {
        apply_double_schema(&self.pool).await?;
        self.bus
            .jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    "LAUNCHER_CMD",
                    vec![SubjectFilter::new("launcher.v0.run.*.cmd.create")?],
                )
                .with_retention(Retention::WorkQueue)
                .with_duplicate_window(Duration::from_millis(100)),
            )
            .await?;
        self.bus
            .jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    "LAUNCHER_EVENTS",
                    vec![SubjectFilter::new("run.v0.completed")?],
                )
                .with_retention(Retention::Limits),
            )
            .await?;
        let guard = Arc::new(launcher_guard(
            public_key,
            iam_base,
            self.pool.clone(),
            self.bus.clone(),
            "launcher-double",
        )?);
        let stream = self.bus.jetstream().get_stream("LAUNCHER_CMD").await?;
        let consumer = stream
            .durable_consumer(&ConsumerSpec::new(
                "launcher-double",
                Some(SubjectFilter::new("launcher.v0.run.*.cmd.create")?),
            ))
            .await?;
        let pool = self.pool.clone();
        let bus = self.bus.clone();
        let task = tokio::spawn(async move {
            let handler = move |request: aioverload_events::command_guard::CommandRequest<
                AgentRunCommand,
            >| {
                let pool = pool.clone();
                let bus = bus.clone();
                async move { handle_run(&pool, &bus, request).await }
            };
            if let Err(error) = guard.serve_stream(&consumer, handler).await {
                tracing::error!(error = %error, "the launcher double stopped");
            }
        });
        self.tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(task);
        Ok(())
    }
}

/// The launcher double's create handler: records the run, replies, and
/// publishes the completion.
async fn handle_run(
    pool: &PgPool,
    bus: &EventBus,
    request: aioverload_events::command_guard::CommandRequest<AgentRunCommand>,
) -> TestResult<serde_json::Value> {
    let command = &request.envelope.payload;
    let run_id: Uuid = request.resource_id.parse()?;
    sqlx::query(
        "INSERT INTO double_runs (run_id, command_id, payload) VALUES ($1, $2, $3)
         ON CONFLICT (run_id) DO NOTHING",
    )
    .bind(run_id)
    .bind(request.command_id)
    .bind(serde_json::to_value(command)?)
    .execute(pool)
    .await?;
    let reply_subject = aioverload_events::subject::Subject::new(
        "launcher",
        Version::V0,
        format!("run.{run_id}.evt.reply"),
    )?;
    let reply = json!({
        "command_id": request.command_id,
        "outcome": { "Ok": { "run_id": run_id } },
    });
    let mut envelope = EventEnvelope::new("launcher-double", reply);
    envelope.correlation_id = Some(request.command_id);
    bus.publish(&reply_subject, &envelope).await?;
    let completed = aioverload_events::lifecycle::RunCompleted {
        run_id,
        session_id: None,
        agent_id: None,
        outcome: aioverload_events::lifecycle::RunOutcome::Succeeded,
        exit_code: Some(0),
        duration_ms: Some(1),
        metadata: std::collections::BTreeMap::new(),
    };
    let subject = aioverload_events::subject::Subject::new("run", Version::V0, "completed")?;
    let mut envelope = EventEnvelope::new("launcher-double", completed);
    envelope.correlation_id = Some(request.command_id);
    bus.jetstream()
        .publish_with_id(&subject, &envelope, &envelope.id.to_string())
        .await?;
    Ok(json!({ "run_id": run_id }))
}

/// A stub of the launcher's HTTP read face: serves `GET /v0/agents/{id}` (a
/// terminal run record) and `GET /v0/agents/{id}/output` (a canned event
/// stream), so the agent step's reconciliation and text capture read a real
/// HTTP face while the launcher double serves the NATS create.
pub struct LauncherReadStub {
    /// The base URL.
    pub base: String,
    /// The serve task.
    _task: tokio::task::JoinHandle<()>,
}

impl LauncherReadStub {
    /// Spawns the stub: every run reads `succeeded` with `text` as the last
    /// assistant message; `None` serves an output stream with no assistant
    /// text (the text-less terminal run).
    pub async fn spawn(text: Option<String>) -> TestResult<Self> {
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let router = axum::Router::new()
            .route(
                "/v0/agents/{id}",
                axum::routing::get(|Path(_id): Path<String>| async {
                    axum::Json(serde_json::json!({
                        "status": "succeeded",
                        "exit_code": 0,
                    }))
                }),
            )
            .route(
                "/v0/agents/{id}/output",
                axum::routing::get(move |Path(_id): Path<String>| {
                    let text = text.clone();
                    async move {
                        let mut frames = vec![
                            serde_json::json!({ "seq": 1, "event": { "kind": "turn.started", "data": {}, "at": null } }).to_string(),
                        ];
                        if let Some(text) = text {
                            frames.push(
                                serde_json::json!({ "seq": 2, "event": { "kind": "agent_message", "data": { "content": text }, "at": null } }).to_string(),
                            );
                        }
                        frames.push(
                            serde_json::json!({ "seq": 3, "event": { "kind": "exit", "data": { "code": 0 }, "at": null } }).to_string(),
                        );
                        let body = frames.join("\n\n") + "\n\n";
                        (
                            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                            body,
                        )
                            .into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Ok(LauncherReadStub {
            base: format!("http://{addr}"),
            _task: task,
        })
    }
}

// ---------------------------------------------------------------------------
// The github-connector module: composed in process over the real bootstrap,
// killed and restarted by the scenarios (abort semantics — all durable state
// lives in Postgres, NATS and S3).
// ---------------------------------------------------------------------------

static LOG_SINKS: std::sync::Mutex<Vec<std::sync::Weak<Mutex<String>>>> =
    std::sync::Mutex::new(Vec::new());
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

fn install_log_capture() -> Arc<Mutex<String>> {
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

/// The composed github-connector module (its HTTP ingress and action
/// consumer), aborted and re-assembled by the crash-window scenarios.
pub struct ConnectorProc {
    workers: Option<aioverload_connectors::bootstrap::GithubConnectorWorkers>,
    http_task: tokio::task::JoinHandle<()>,
    /// The base URL of its HTTP ingress.
    pub base: String,
    /// The captured log buffer, for diagnostics and the secret scan.
    stderr: Arc<Mutex<String>>,
}

impl ConnectorProc {
    /// Boots the connector against the stack and waits for its health probe.
    pub async fn spawn(
        stack: &Stack,
        sim_base: &str,
        service_token: &str,
        webhook_secret: &str,
        installations: &str,
        journal_lease_ms: u64,
    ) -> TestResult<Self> {
        Self::spawn_with(
            &stack.connectors_db_url,
            &stack.nats_url,
            &stack.iam_base,
            &stack.public_key,
            sim_base,
            service_token,
            webhook_secret,
            installations,
            journal_lease_ms,
            None,
            false,
        )
        .await
    }

    /// Boots the connector against explicit coordinates (a caller with its
    /// own datastores). `objects` wires the snapshot/publish hand-off: the
    /// S3 endpoint and bucket of the test's object store, plus the
    /// allowlisted repository catalog entry `platform → octo/platform`.
    /// `import_issues` opts the catalog into the ADR-0035 §6 import family
    /// and adds a second, non-importing entry (`docs → octo/docs`) so the
    /// opted-out case has a known repository.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_with(
        db_url: &str,
        nats_url: &str,
        iam_base: &str,
        public_key: &str,
        sim_base: &str,
        service_token: &str,
        webhook_secret: &str,
        installations: &str,
        journal_lease_ms: u64,
        objects: Option<(&str, &str)>,
        import_issues: bool,
    ) -> TestResult<Self> {
        use aioverload_connectors::config::Secret;
        use aioverload_connectors::github::config::{GithubConnectorConfig, RepositoryEntry};
        use aioverload_shared::objects::ObjectStorageConfig;

        let installation: u64 = installations.parse()?;
        let mut config = GithubConnectorConfig::default();
        config.db.url = db_url.to_string();
        config.events.nats_url = Some(nats_url.to_string());
        config.guard.iam_url = iam_base.to_string();
        config.guard.token_public_key = public_key.to_string();
        config.iam.service_token = Some(Secret::new(service_token));
        config.github.app_id = github_sim::SIM_APP_ID.to_string();
        config.github.installations = installations.to_string();
        config.github.api_base = sim_base.to_string();
        config.github.private_key = Some(Secret::new(github_sim::SIM_APP_KEY_PEM));
        config.github.webhook_secret = Some(Secret::new(webhook_secret));
        config.github.repositories.insert(
            "platform".to_string(),
            RepositoryEntry {
                owner_repo: "octo/platform".to_string(),
                installation,
                base_branch: "main".to_string(),
                import_issues,
            },
        );
        if import_issues {
            config.github.repositories.insert(
                "docs".to_string(),
                RepositoryEntry {
                    owner_repo: "octo/docs".to_string(),
                    installation,
                    base_branch: "main".to_string(),
                    import_issues: false,
                },
            );
        }
        config.journal.lease_ms = journal_lease_ms;
        if let Some((endpoint, bucket)) = objects {
            config.objects.s3 = Some(ObjectStorageConfig {
                endpoint: Some(endpoint.to_string()),
                bucket: bucket.to_string(),
                region: None,
                access_key_id: "test-key-id".to_string(),
                secret_access_key: "test-s3-secret".to_string(),
                allow_http: true,
                sse_kms_key_id: None,
            });
        }

        let stderr = install_log_capture();
        let module =
            aioverload_connectors::bootstrap::GithubConnectorModule::assemble(config, true).await?;
        let router = module.router(false)?;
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
        let connector = ConnectorProc {
            workers: Some(workers),
            http_task,
            base: format!("http://{addr}"),
            stderr,
        };
        connector.wait_healthy().await.map_err(|e| {
            let logs = connector.logs();
            format!("{e}; the connector logs:\n{logs}")
        })?;
        Ok(connector)
    }

    /// Polls the webhook verification door until the connector's HTTP face
    /// answers (a 401 missing-HMAC refusal proves the server is serving).
    async fn wait_healthy(&self) -> TestResult<()> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            if let Ok(response) = reqwest::Client::new()
                .post(format!("{}/webhooks/github/verify", self.base))
                .send()
                .await
                && response.status() == reqwest::StatusCode::UNAUTHORIZED
            {
                return Ok(());
            }
            if attempt > 100 {
                return Err("the connector never became healthy".into());
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    /// The captured logs, for diagnostics and the secret scan.
    pub fn logs(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Aborts the consumer and HTTP face immediately (kill -9 semantics:
    /// in-flight work is dropped where it stood; the durable journal and
    /// stream carry recovery on the next spawn).
    pub async fn kill(&mut self) {
        self.http_task.abort();
        if let Some(workers) = self.workers.take() {
            workers.shutdown().await;
        }
    }
}

impl Drop for ConnectorProc {
    fn drop(&mut self) {
        self.http_task.abort();
        if let Some(workers) = self.workers.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move { workers.shutdown().await });
        }
    }
}
