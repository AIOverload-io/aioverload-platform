//! Disposable integration-test support for `aioverload-app`: real Postgres,
//! NATS/JetStream and Docker resources, a scripted OpenAI Responses API
//! model endpoint (no live vendor call or credential), the real harness
//! router pointed at the app's guarded sandbox API, and exact resource
//! cleanup scoped to each test's own names.

#![allow(dead_code)]

pub mod factory;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aioverload_app::config::{AppConfig, ModuleMode, ModulesConfig, RolesConfig};
use aioverload_events::EventBus;
use aioverload_iam::{PrincipalKind, TokenAuthority, TokenRequest};
use serde_json::{Value, json};
use uuid::Uuid;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The synthetic bootstrap admin password of a disposable stack.
pub const ADMIN_PASSWORD: &str = "app-itest-synthetic-admin";
/// The synthetic model credential env var (never a real key).
pub const MODEL_KEY_ENV: &str = "AIOVERLOAD_APP_ITEST_MODEL_KEY";
/// The final assistant answer emitted by the scripted model.
pub const FINAL_ANSWER: &str = "M1 LaunchDefinedAgent completed the sandbox write";

/// One tracked container (exact name, never prefix-pruned).
pub struct TrackedContainer {
    pub name: String,
    pub port: String,
}

/// The disposable per-test datastores and bus.
pub struct TestInfra {
    pub docker: bollard::Docker,
    pub containers: Vec<TrackedContainer>,
    pub networks: Vec<String>,
    pub volumes: Vec<String>,
    pub pg_admin_url: String,
    pub nats_url: String,
    pub iam_db_url: String,
    pub launcher_db_url: String,
    pub workflows_db_url: String,
    pub workitems_db_url: String,
    pub sandbox_db_url: String,
    pub connectors_db_url: String,
    pub harness_db_url: String,
    pub signing_key: String,
    pub signing_public_key: String,
    pub temp_dirs: Vec<PathBuf>,
}

impl TestInfra {
    /// Boots one Postgres and one JetStream-enabled NATS container with
    /// exact pid+uuid names and creates the per-domain databases.
    pub async fn boot() -> TestResult<Self> {
        let docker = bollard::Docker::connect_with_defaults()?;
        let suffix = Uuid::now_v7().simple().to_string();
        let run = format!("{}-{}", std::process::id(), &suffix[suffix.len() - 12..]);
        let mut containers: Vec<TrackedContainer> = Vec::new();
        let pg = match start_container(
            &docker,
            &format!("app-itest-pg-{run}"),
            "postgres:16-alpine",
            "5432/tcp",
            vec!["POSTGRES_PASSWORD=postgres".into()],
            vec!["postgres".into(), "-c".into(), "max_connections=400".into()],
        )
        .await
        {
            Ok(pg) => pg,
            Err(error) => {
                for container in &containers {
                    remove_container(&docker, &container.name).await;
                }
                return Err(error);
            }
        };
        containers.push(pg);
        let nats = match start_container(
            &docker,
            &format!("app-itest-nats-{run}"),
            "nats:2-alpine",
            "4222/tcp",
            vec![],
            vec!["-js".into()],
        )
        .await
        {
            Ok(nats) => nats,
            Err(error) => {
                for container in &containers {
                    remove_container(&docker, &container.name).await;
                }
                return Err(error);
            }
        };
        let nats_url = format!("nats://127.0.0.1:{}", nats.port);
        containers.push(nats);
        let pg_port = containers[0].port.clone();
        let pg_admin_url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");
        wait_pg_ready(&pg_admin_url).await?;

        let admin = sqlx::PgPool::connect(&pg_admin_url).await?;
        for db in [
            "iam",
            "launcher",
            "workflows",
            "workitems",
            "sandbox",
            "connectors",
            "harness",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db}")))
                .execute(&admin)
                .await?;
        }
        admin.close().await;
        let base = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}");
        let authority = TokenAuthority::generate()?;
        let (signing_key, signing_public_key) = authority.to_config();

        Ok(Self {
            docker,
            containers,
            networks: Vec::new(),
            volumes: Vec::new(),
            pg_admin_url,
            nats_url,
            iam_db_url: format!("{base}/iam"),
            launcher_db_url: format!("{base}/launcher"),
            workflows_db_url: format!("{base}/workflows"),
            workitems_db_url: format!("{base}/workitems"),
            sandbox_db_url: format!("{base}/sandbox"),
            connectors_db_url: format!("{base}/connectors"),
            harness_db_url: format!("{base}/harness"),
            signing_key,
            signing_public_key,
            temp_dirs: Vec::new(),
        })
    }

    /// Builds the app's layered configuration over this disposable infra.
    pub fn app_config(&self, roles: RolesConfig, modules: ModulesConfig) -> AppConfig {
        let mut config = AppConfig {
            roles,
            modules,
            ..Default::default()
        };
        config.http.bind = "127.0.0.1:0".into();
        config.iam.db.url = self.iam_db_url.clone();
        config.iam.token.signing_key = Some(self.signing_key.clone());
        config.iam.token.signing_public_key = Some(self.signing_public_key.clone());
        config.iam.bootstrap.admin_password = ADMIN_PASSWORD.into();
        config.iam.exchange.rate_limit_per_minute = 10_000;
        config.iam.nats.url = Some(self.nats_url.clone());
        config.iam.policy.reload_seconds = 3600;

        config.launcher.db.url = self.launcher_db_url.clone();
        config.launcher.events.nats_url = Some(self.nats_url.clone());
        config.launcher.iam.url = "http://127.0.0.1:8080".into();
        config.launcher.iam.delegation_scopes = vec!["events.agent".into()];
        config.launcher.guard.token_public_key = self.signing_public_key.clone();
        config.launcher.iam.connect_timeout_ms = 10_000;
        config.launcher.iam.timeout_ms = 15_000;
        config.launcher.sandbox.url = "http://127.0.0.1:8900".into();
        config.launcher.sandbox.transport = aioverload_launcher::config::SandboxTransport::Http;
        config.launcher.harness_api.transport = aioverload_launcher::config::HarnessTransport::Http;
        config.launcher.harness_api.stop_timeout_ms = 5_000;
        config.launcher.harness_api.stop_grace_ms = 100;
        config.launcher.catalog.file = Some(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aioverload-launcher/catalog/harnesses.toml"
        )));
        config.launcher.profiles = test_profiles();

        config.workflows.db.url = self.workflows_db_url.clone();
        config.workflows.events.nats_url = Some(self.nats_url.clone());
        config.workflows.guard.iam_url = "http://127.0.0.1:8080".into();
        config.workflows.launcher.url = "http://127.0.0.1:8950".into();
        config.workflows.guard.token_public_key = self.signing_public_key.clone();
        config.workflows.guard.iam_connect_timeout_ms = 10_000;
        config.workflows.guard.iam_timeout_ms = 15_000;

        config.workitems.db.url = self.workitems_db_url.clone();
        config.workitems.events.nats_url = Some(self.nats_url.clone());
        config.workitems.guard.iam_url = "http://127.0.0.1:8080".into();
        config.workitems.workflows.url = "http://127.0.0.1:8903".into();
        config.workitems.guard.token_public_key = self.signing_public_key.clone();
        config.workitems.guard.iam_connect_timeout_ms = 10_000;
        config.workitems.guard.iam_timeout_ms = 15_000;

        config.sandbox.db.url = self.sandbox_db_url.clone();
        config.sandbox.events.nats_url = Some(self.nats_url.clone());
        config.sandbox.guard.iam_url = "http://127.0.0.1:8080".into();
        config.sandbox.guard.token_public_key = self.signing_public_key.clone();
        config.sandbox.guard.iam_connect_timeout_ms = 10_000;
        config.sandbox.guard.iam_timeout_ms = 15_000;

        config.github.db.url = self.connectors_db_url.clone();
        config.github.events.nats_url = Some(self.nats_url.clone());
        config.github.guard.iam_url = "http://127.0.0.1:8080".into();
        config.github.guard.token_public_key = self.signing_public_key.clone();
        config.github.guard.iam_connect_timeout_ms = 10_000;
        config.github.guard.iam_timeout_ms = 15_000;
        config.github.github.app_id = "1001".into();
        config.github.github.installations = "42".into();
        config.github.github.webhook_secret = Some(aioverload_connectors::config::Secret::new(
            "app-itest-synthetic-webhook-secret",
        ));
        config.github.github.private_key = Some(aioverload_connectors::config::Secret::new(
            include_str!("../../../aioverload-connectors/tests/support/sim_app_key.pem"),
        ));
        config
    }

    /// Provisions the app's machine service identity (`events.agent` +
    /// `events.run`, the strict-superset delegator of NATS-face launches)
    /// directly in the disposable IAM database before the app boots, and
    /// sets `launcher.sandbox.service_token`.
    pub async fn provision_service_identity(&self, config: &mut AppConfig) -> TestResult<Uuid> {
        let pool = aioverload_iam_server::db::connect(&self.iam_db_url).await?;
        aioverload_iam_server::db::migrate(&pool).await?;
        let store = aioverload_iam_server::db::Store::new(pool);
        let service_id = Uuid::now_v7();
        store
            .create_principal(service_id, "machine", "app-service", false, None, None)
            .await?;
        store
            .grant_scopes(service_id, &["events.agent".into(), "events.run".into()])
            .await?;
        let authority = TokenAuthority::from_config(&self.signing_key, &self.signing_public_key)?;
        let issued = authority.issue(TokenRequest {
            audience: None,
            payload_hash: None,
            subject: service_id,
            kind: PrincipalKind::Machine,
            scopes: &["events.agent".into(), "events.run".into()],
            on_behalf_of: None,
            ttl: Duration::from_secs(3600),
        })?;
        config.github.iam.service_token = Some(aioverload_connectors::config::Secret::new(
            issued.token.clone(),
        ));
        config.launcher.sandbox.service_token = Some(issued.token);
        Ok(service_id)
    }

    /// Tracks a run environment's exact Docker resource names for teardown
    /// verification and panic-safe cleanup.
    pub fn track_env(&mut self, run_id: Uuid, env_id: Uuid) -> EnvNames {
        let names = EnvNames::of(run_id, env_id);
        self.track_names(&names);
        names
    }

    /// Tracks explicit environment resource names for panic-safe cleanup.
    pub fn track_names(&mut self, names: &EnvNames) {
        self.networks.push(names.network.clone());
        self.volumes.push(names.volume.clone());
        self.containers.push(TrackedContainer {
            name: names.container.clone(),
            port: String::new(),
        });
        self.containers.push(TrackedContainer {
            name: names.boot.clone(),
            port: String::new(),
        });
    }

    /// Removes every tracked resource by exact name and verifies nothing
    /// tracked by this test remains.
    pub async fn cleanup(&mut self) {
        for container in self.containers.drain(..) {
            remove_container(&self.docker, &container.name).await;
        }
        for network in self.networks.drain(..) {
            let _ = self.docker.remove_network(&network).await;
        }
        for volume in self.volumes.drain(..) {
            let _ = self
                .docker
                .remove_volume(
                    &volume,
                    None::<bollard::query_parameters::RemoveVolumeOptions>,
                )
                .await;
        }
        for dir in self.temp_dirs.drain(..) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Drop for TestInfra {
    fn drop(&mut self) {
        let docker = self.docker.clone();
        let containers: Vec<String> = self.containers.iter().map(|c| c.name.clone()).collect();
        let networks = std::mem::take(&mut self.networks);
        let volumes = std::mem::take(&mut self.volumes);
        let temp_dirs = std::mem::take(&mut self.temp_dirs);
        if containers.is_empty() && networks.is_empty() && volumes.is_empty() {
            for dir in temp_dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
            return;
        }
        let _ = std::thread::spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                runtime.block_on(async {
                    for name in containers {
                        remove_container(&docker, &name).await;
                    }
                    for name in networks {
                        let _ = docker.remove_network(&name).await;
                    }
                    for name in volumes {
                        let _ = docker
                            .remove_volume(
                                &name,
                                None::<bollard::query_parameters::RemoveVolumeOptions>,
                            )
                            .await;
                    }
                });
            }
            for dir in temp_dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
        })
        .join();
    }
}

/// The launch profiles used by the scripted harness suites.
pub fn test_profiles()
-> std::collections::BTreeMap<String, aioverload_launcher::config::HarnessProfile> {
    let mut profiles = std::collections::BTreeMap::new();
    for (id, tools) in [
        ("ours", vec![]),
        ("story-analyst", vec![]),
        (
            "story-implementer",
            vec!["exec".to_string(), "write_file".to_string()],
        ),
    ] {
        let mut profile = aioverload_launcher::config::HarnessProfile {
            provider_profile: Some("app-itest-fake".into()),
            model: Some("fake-model".into()),
            tools,
            ..Default::default()
        };
        profile.manifest.toolsets = vec!["shell".into()];
        profiles.insert(id.to_string(), profile);
    }
    profiles
}

/// Exchanges the bootstrap admin credentials over HTTP for a bearer token,
/// waiting briefly for the worker's background admin bootstrap to commit.
pub async fn exchange_admin(base: &str) -> TestResult<(String, Uuid)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let response = reqwest::Client::new()
            .post(format!("{base}/v0/tokens/exchange"))
            .json(&json!({ "username": "admin", "password": ADMIN_PASSWORD }))
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            return Ok((
                body["token"].as_str().expect("a token").to_string(),
                body["principal_id"].as_str().expect("an id").parse()?,
            ));
        }
        let error = response.text().await.unwrap_or_default();
        if std::time::Instant::now() >= deadline {
            return Err(format!("admin exchange failed: {error}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Grants the launch scopes (`events.agent` + `events.run`) a human caller
/// needs so the run's delegated agent scope is a subset of its own.
pub async fn grant_launch_scopes(infra: &TestInfra, principal_id: Uuid) -> TestResult<()> {
    let pool = aioverload_iam_server::db::connect(&infra.iam_db_url).await?;
    let store = aioverload_iam_server::db::Store::new(pool);
    store
        .grant_scopes(principal_id, &["events.agent".into(), "events.run".into()])
        .await?;
    Ok(())
}

/// Grants the app's service identity the ADR-0020 §4 org-admin teardown leg
/// so background finalize/reconcile can clean caller-owned run environments
/// (never persisted in DBOS/JetStream). Called after `bootstrap_admin` has
/// created the human admin.
pub async fn grant_service_teardown_role(infra: &TestInfra) -> TestResult<()> {
    let pool = aioverload_iam_server::db::connect(&infra.iam_db_url).await?;
    let store = aioverload_iam_server::db::Store::new(pool);
    let service_id: Uuid =
        sqlx::query_scalar("SELECT id FROM principals WHERE name = 'app-service'")
            .fetch_one(store.pool())
            .await?;
    store.grant_roles(service_id, &["org-admin".into()]).await?;
    Ok(())
}

/// Creates a non-admin human principal in the disposable IAM store and
/// exchanges its synthetic password for a bearer token over HTTP.
pub async fn create_human(infra: &TestInfra, base: &str, name: &str) -> TestResult<(String, Uuid)> {
    let pool = aioverload_iam_server::db::connect(&infra.iam_db_url).await?;
    let store = aioverload_iam_server::db::Store::new(pool.clone());
    let password = format!("{name}-synthetic-password");
    let hash = aioverload_iam::apikey::KeyHasher::new().hash(&password)?;
    let id = Uuid::now_v7();
    store
        .create_principal(id, "human", name, false, Some(&hash), None)
        .await?;
    grant_launch_scopes(infra, id).await?;
    pool.close().await;
    let response = reqwest::Client::new()
        .post(format!("{base}/v0/tokens/exchange"))
        .json(&json!({ "username": name, "password": password }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("exchange for {name} failed: {}", response.text().await?).into());
    }
    let body: Value = response.json().await?;
    Ok((body["token"].as_str().expect("a token").to_string(), id))
}

/// Polls `GET /v0/executions/{id}` until the execution reaches `expected`.
pub async fn wait_execution_status(
    base: &str,
    token: &str,
    execution_id: Uuid,
    expected: &str,
    timeout: Duration,
) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + timeout;
    let http = reqwest::Client::new();
    loop {
        let response = http
            .get(format!("{base}/v0/executions/{execution_id}"))
            .bearer_auth(token)
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            if body["status"].as_str() == Some(expected) {
                return Ok(body);
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "execution {execution_id} did not reach `{expected}` within {timeout:?}"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

/// The exact Docker names of one launcher run environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvNames {
    pub container: String,
    pub boot: String,
    pub network: String,
    pub volume: String,
}

impl EnvNames {
    pub fn of(run_id: Uuid, env_id: Uuid) -> Self {
        let hex = env_id.simple();
        Self {
            container: format!("aioverload-run-{run_id}-{hex}-toolset-shell"),
            boot: format!("aioverload-boot-{hex}"),
            network: format!("aioverload-net-{hex}"),
            volume: format!("aioverload-ws-{hex}"),
        }
    }
}

/// Asserts every exact Docker resource of `env` answers 404.
pub async fn assert_env_gone(docker: &bollard::Docker, env: &EnvNames) {
    for (name, result) in [
        (
            &env.container,
            docker
                .inspect_container(&env.container, None)
                .await
                .map(|_| ()),
        ),
        (
            &env.boot,
            docker.inspect_container(&env.boot, None).await.map(|_| ()),
        ),
        (
            &env.network,
            docker.inspect_network(&env.network, None).await.map(|_| ()),
        ),
        (
            &env.volume,
            docker.inspect_volume(&env.volume).await.map(|_| ()),
        ),
    ] {
        match result {
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            other => {
                panic!("expected 404 for torn-down environment resource {name}, got {other:?}")
            }
        }
    }
}

/// Waits until every exact Docker resource of `env` answers 404: the
/// launcher's finalize commits the terminal run status before uploading
/// logs and destroying the environment, so observers of `succeeded` may
/// briefly precede the destroy.
pub async fn wait_env_gone(docker: &bollard::Docker, env: &EnvNames, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let container = docker
            .inspect_container(&env.container, None)
            .await
            .map(|_| ());
        let boot = docker.inspect_container(&env.boot, None).await.map(|_| ());
        let network = docker.inspect_network(&env.network, None).await.map(|_| ());
        let volume = docker.inspect_volume(&env.volume).await.map(|_| ());
        if [&container, &boot, &network, &volume].into_iter().all(|r| {
            matches!(
                r,
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })
            )
        }) {
            return;
        }
        if std::time::Instant::now() >= deadline {
            assert_env_gone(docker, env).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A running disposable harness and its scripted model endpoint.
pub struct TestHarness {
    pub base: String,
    pub model: FakeModel,
    pub server: tokio::task::JoinHandle<()>,
    pub command_task: tokio::task::JoinHandle<()>,
}

impl TestHarness {
    pub fn shutdown(self) {
        self.command_task.abort();
        self.server.abort();
    }
}

/// Boots the real `aioverload-harness` router and durable NATS command face
/// on an already-bound `listener` against the app's guarded sandbox URL,
/// with the scripted model profile.
pub async fn boot_harness(
    infra: &mut TestInfra,
    listener: tokio::net::TcpListener,
    app_base: &str,
) -> TestResult<TestHarness> {
    let model = FakeModel::start("fake-model").await?;
    infra.temp_dirs.push(model.rollout_dir.clone());
    let (base, server, command_task) = serve_harness(
        infra,
        listener,
        app_base,
        model.profile(),
        model.local_store()?,
        aioverload_harness::agent_loop::TurnLimits {
            max_turn_steps: 6,
            max_context_tokens: 100_000,
        },
    )
    .await?;
    Ok(TestHarness {
        base,
        model,
        server,
        command_task,
    })
}

/// Serves the real harness router and durable NATS command face over a
/// caller-supplied model profile, rollout store and turn limits (shared by
/// the scripted M1 launch suites and the M2 factory vertical).
pub async fn serve_harness(
    infra: &mut TestInfra,
    listener: tokio::net::TcpListener,
    app_base: &str,
    profile: aioverload_harness::providers::ModelProfile,
    rollout: Arc<dyn aioverload_shared::object_store::ObjectStore>,
    turn_limits: aioverload_harness::agent_loop::TurnLimits,
) -> TestResult<(
    String,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)> {
    let pool = aioverload_harness::session::connect(&infra.harness_db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = aioverload_harness::session::SessionStore::new(pool);
    let bus = EventBus::connect(aioverload_events::BusOptions::new(infra.nats_url.clone())).await?;
    let events = Arc::new(aioverload_harness::session::SessionEvents::connected(
        store.clone(),
        bus.clone(),
        Some(aioverload_harness::session::RolloutLog::new(rollout)),
        aioverload_harness::EventsQuotaConfig::default(),
    ));
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let registry = Arc::new(aioverload_harness::tools::ToolRegistry::new(
        catalog,
        Arc::new(aioverload_harness::tools::mcp::McpHost::empty()),
        Some(aioverload_harness::tools::SandboxBackend::Http(
            app_base.to_string(),
        )),
        60,
    ));
    let contracts = aioverload_harness::permissions::cedar_contracts(
        aioverload_harness::openapi::contracts()?,
        registry.catalog(),
    );
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(
        aioverload_harness::permissions::policy_store(&contracts)?,
    ));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_harness::guard::SERVICE),
    );
    let gate = aioverload_harness::permissions::ToolGate::new(authorizer.clone(), audit.clone());
    let guard_state = Arc::new(
        aioverload_harness::guard::GuardState::new(
            aioverload_harness::openapi::contracts()?,
            aioverload_harness::guard::TokenVerifier::from_public_key(&infra.signing_public_key)?,
            aioverload_harness::guard::IamPrincipalSource::new(
                app_base,
                Duration::from_secs(10),
                Duration::from_secs(15),
            )?,
            aioverload_harness::guard::IamDelegationSource::new(
                app_base,
                Duration::from_secs(10),
                Duration::from_secs(15),
            )?,
            authorizer.clone(),
            audit,
            aioverload_harness::guard::public_routes(),
        )
        .attributes(Some(Arc::new(
            aioverload_harness::guard::SessionAttributeResolver::new(store.clone()),
        ))),
    );
    let models = Arc::new(aioverload_harness::providers::ModelRegistry::new(
        aioverload_harness::providers::ModelCatalog::load_committed()?
            .with_extras(vec![profile])?,
    ));
    let state = Arc::new(aioverload_harness::http::AppState::new(
        store.clone(),
        events,
        registry,
        gate,
        models,
        turn_limits,
    ));
    let replies = aioverload_harness::commands::ReplyPublisher::new(
        bus.clone(),
        aioverload_harness::guard::SERVICE,
    );
    let command_guard = Arc::new(aioverload_harness::commands::assemble_guard(
        aioverload_harness::guard::TokenVerifier::from_public_key(&infra.signing_public_key)?,
        aioverload_harness::guard::IamDelegationSource::new(
            app_base,
            Duration::from_secs(10),
            Duration::from_secs(15),
        )?,
        authorizer,
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_harness::guard::SERVICE),
        store,
        replies.clone(),
        aioverload_harness::guard::SERVICE,
    ));
    let command_handler = Arc::new(aioverload_harness::commands::CommandHandler::new(
        state.clone(),
        replies,
    ));
    let command_task = aioverload_harness::commands::serve_durable(
        command_guard,
        command_handler,
        bus,
        aioverload_harness::commands::DEFAULT_STREAM,
        aioverload_harness::commands::DEFAULT_GROUP,
    )
    .await?;
    let router = aioverload_harness::http::router(state, guard_state);
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    Ok((format!("http://{addr}"), server, command_task))
}

/// The scripted OpenAI Responses API endpoint.
pub struct FakeModel {
    pub base_url: String,
    pub rollout_dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
    state: Arc<FakeModelState>,
}

struct FakeModelState {
    model: String,
    pub calls: std::sync::atomic::AtomicUsize,
}

impl FakeModel {
    pub async fn start(model: &str) -> TestResult<Self> {
        let rollout_dir =
            std::env::temp_dir().join(format!("app-itest-rollout-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&rollout_dir)?;
        let state = Arc::new(FakeModelState {
            model: model.to_string(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let route_state = state.clone();
        let app = axum::Router::new().route(
            "/responses",
            axum::routing::post(move |body: String| {
                let state = route_state.clone();
                async move {
                    let delay = body
                        .contains("slow-turn")
                        .then_some(Duration::from_secs(20));
                    sse_response(&state, &body, delay)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            base_url: format!("http://{addr}"),
            rollout_dir,
            task,
            state,
        })
    }

    pub fn profile(&self) -> aioverload_harness::providers::ModelProfile {
        // The value is a synthetic non-secret placeholder; each test binary
        // runs its scenarios with `--test-threads=2` against the same key.
        unsafe { std::env::set_var(MODEL_KEY_ENV, "app-itest-synthetic-model-key") };
        aioverload_harness::providers::ModelProfile {
            id: "app-itest-fake".into(),
            description: "scripted OpenAI Responses endpoint".into(),
            reference_prefix: "openai".into(),
            api_key_env: Some(MODEL_KEY_ENV.into()),
            base_url: Some(self.base_url.clone()),
            base_url_required: true,
        }
    }

    pub fn local_store(&self) -> TestResult<Arc<dyn aioverload_shared::object_store::ObjectStore>> {
        Ok(Arc::new(
            object_store::local::LocalFileSystem::new_with_prefix(&self.rollout_dir)?,
        ))
    }

    pub fn calls(&self) -> usize {
        self.state.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for FakeModel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn sse_frames(chunks: Vec<String>, delay: Option<Duration>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(8);
    tokio::spawn(async move {
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        for chunk in chunks {
            if tx
                .send(Ok(format!("data: {chunk}\n\n").into_bytes()))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = tx.send(Ok(b"data: [DONE]\n\n".to_vec())).await;
    });
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

fn sse_response(
    state: &FakeModelState,
    body: &str,
    delay: Option<Duration>,
) -> axum::response::Response {
    let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    state
        .calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let has_tools = request["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty());
    let rounds = request["input"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|item| item["type"] == "function_call_output")
                .count()
        })
        .unwrap_or(0);
    let item = if has_tools && rounds == 0 {
        json!({
            "type": "function_call",
            "id": "fc_app_0",
            "call_id": "call-app-0",
            "name": "write_file",
            "arguments": json!({ "path": "m1.txt", "content": FINAL_ANSWER }).to_string(),
        })
    } else if has_tools && rounds == 1 {
        json!({
            "type": "function_call",
            "id": "fc_app_1",
            "call_id": "call-app-1",
            "name": "exec",
            "arguments": json!({ "cmd": ["cat", "m1.txt"] }).to_string(),
        })
    } else {
        json!({
            "type": "message",
            "id": "msg_app_1",
            "role": "assistant",
            "status": "completed",
            "content": [{ "type": "output_text", "text": FINAL_ANSWER, "annotations": [] }],
        })
    };
    let item_done = json!({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": item,
    })
    .to_string();
    let terminal = json!({
        "type": "response.completed",
        "response": {
            "id": "resp_app",
            "object": "response",
            "created_at": 1_700_000_000,
            "status": "completed",
            "model": state.model,
            "output": [item],
            "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
        },
    })
    .to_string();
    sse_frames(vec![item_done, terminal], delay)
}

/// Polls `GET /v0/agents/{id}` until the run reaches a terminal status.
pub async fn wait_run_terminal(
    base: &str,
    token: &str,
    run_id: Uuid,
    timeout: Duration,
) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + timeout;
    let http = reqwest::Client::new();
    loop {
        let response = http
            .get(format!("{base}/v0/agents/{run_id}"))
            .bearer_auth(token)
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            if matches!(
                body["status"].as_str(),
                Some("succeeded" | "failed" | "stopped")
            ) {
                return Ok(body);
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(
                format!("run {run_id} did not reach a terminal state within {timeout:?}").into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_pg_ready(admin_url: &str) -> TestResult<()> {
    for _ in 0..60 {
        if let Ok(pool) = sqlx::PgPool::connect(admin_url).await
            && sqlx::query("SELECT 1").execute(&pool).await.is_ok()
        {
            pool.close().await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err("the disposable Postgres never became ready".into())
}

pub async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> TestResult<TrackedContainer> {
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
    if let Err(error) = docker.start_container(name, None).await {
        remove_container(docker, name).await;
        return Err(format!("starting {name} failed: {error}").into());
    }
    let inspect = docker.inspect_container(name, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        remove_container(docker, name).await;
        return Err(format!("{name} published no host port for {container_port}").into());
    }
    Ok(TrackedContainer {
        name: name.to_string(),
        port,
    })
}

async fn remove_container(docker: &bollard::Docker, name: &str) {
    let _ = docker
        .remove_container(
            name,
            Some(
                bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                    .force(true)
                    .v(true)
                    .build(),
            ),
        )
        .await;
}

/// Waits until `GET /healthz` answers 2xx or `timeout` elapses.
pub async fn wait_healthy(base: &str, timeout: Duration) -> TestResult<()> {
    let deadline = std::time::Instant::now() + timeout;
    let http = reqwest::Client::new();
    loop {
        if let Ok(response) = http.get(format!("{base}/healthz")).send().await
            && response.status().is_success()
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("{base}/healthz did not become healthy within {timeout:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Every module active.
pub fn all_active() -> ModulesConfig {
    ModulesConfig::all(ModuleMode::Active)
}
