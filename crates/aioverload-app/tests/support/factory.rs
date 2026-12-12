//! App-driven Story→PR factory support (M2a): composes the real
//! `aioverload_app::App` (IAM, launcher, Flow, workitems, official GitHub
//! connector, Portal, sandbox) plus the separately deployed real harness
//! over disposable snapshot databases — current committed migrations plus
//! representative pre-existing fixtures (no live stack volume exists on
//! this host, so no copy of live data is claimed). Postgres and SeaweedFS
//! are leased per test binary through the existing workitems
//! `SuiteLease`; NATS, the GitHub simulator, the scripted model, the S3
//! bucket and every Docker label/name scope are isolated per test.

#![allow(dead_code)]

#[path = "../../../aioverload-connectors/tests/support/github_sim.rs"]
pub mod github_sim;
#[path = "../../../aioverload-workitems/tests/support/integrated.rs"]
pub mod integrated;

use std::sync::Arc;
use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{AppConfig, RolesConfig};
use aioverload_events::EventBus;
use aioverload_iam::TokenAuthority;
use aioverload_launcher::config::HarnessProfile;
use aioverload_shared::object_store::ObjectStoreExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    EnvNames, TestInfra, TrackedContainer, all_active, assert_env_gone, exchange_admin,
    grant_service_teardown_role, serve_harness, wait_healthy,
};
pub use super::{TestResult, TrackedContainer as Container, start_container};

/// The story-refinement definition the assignment starts.
pub const REFINEMENT_DEFINITION: &str =
    include_str!("../../../aioverload-workitems/contracts/workflows/story-refinement.json");
/// The story-implementation definition the decide starts.
pub const IMPL_DEFINITION: &str =
    include_str!("../../../aioverload-workitems/contracts/workflows/story-implementation.json");

/// The harness model profile id shared by the launcher profiles and the
/// scripted [`integrated::FactoryModel`].
pub const FACTORY_MODEL_PROFILE: &str = "app-factory-fake";

/// An authenticated HTTP client for one bearer token.
pub struct Api {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Api {
    /// Builds a client for `base` presenting `token`.
    pub fn new(base: &str, token: &str) -> Self {
        Self {
            base: base.to_string(),
            token: token.to_string(),
            http: reqwest::Client::new(),
        }
    }

    /// The bearer token this client presents.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// GET returning `(status, json)`.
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

    /// POST returning `(status, json)`.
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

/// The representative pre-existing rows committed to the snapshot before
/// the app under test boots.
pub struct SnapshotSeed {
    /// The pre-existing non-admin human reporter.
    pub reporter_name: String,
    /// The reporter's synthetic disposable password.
    pub reporter_password: String,
    /// The reporter's principal id.
    pub reporter_id: Uuid,
    /// A pre-existing project owned by the reporter, with `platform`
    /// registered and a second human as a project member.
    pub project_id: Uuid,
    /// The project member's principal id.
    pub member_id: Uuid,
    /// A historical Epic of the snapshot project.
    pub epic_id: Uuid,
    /// A historical Story already `done` before the app boots.
    pub done_story_id: Uuid,
    /// The historical completed Flow execution id.
    pub historical_execution_id: Uuid,
    /// The historical succeeded launcher run id.
    pub historical_run_id: Uuid,
}

/// Captured `tracing` output of the app and harness in this test process.
pub type LogCapture = Arc<std::sync::Mutex<String>>;

static LOG_SINKS: std::sync::Mutex<Vec<std::sync::Weak<std::sync::Mutex<String>>>> =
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

fn install_log_capture() -> LogCapture {
    let buffer: LogCapture = Arc::new(std::sync::Mutex::new(String::new()));
    LOG_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_writer(BroadcastWriter)
            .try_init();
    });
    LOG_SINKS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Arc::downgrade(&buffer));
    buffer
}

/// The disposable factory infrastructure leased for one test.
pub struct FactoryInfra {
    /// The app's disposable view (databases, NATS, keys, cleanup).
    pub infra: TestInfra,
    /// Keeps the process-shared Postgres + SeaweedFS pair alive.
    pub lease: integrated::SuiteLease,
    /// The per-test S3 bucket shared by launcher and connector.
    pub objects: integrated::FactoryObjects,
    /// The simulated GitHub API + codeload.
    pub sim: github_sim::GithubSim,
    /// The scripted OpenAI Responses model.
    pub model: integrated::FactoryModel,
    /// The pre-existing snapshot fixtures.
    pub seed: SnapshotSeed,
    /// The captured app + harness logs of this test.
    pub logs: LogCapture,
    /// Present only in the opt-in M2b live smoke: the real GitHub App and
    /// real model coordinates (`None` for the scripted M2a suite).
    pub live: Option<integrated::LiveFactoryEnv>,
}

impl FactoryInfra {
    /// Boots the isolated NATS, leases the shared Postgres/SeaweedFS,
    /// creates the per-test databases and bucket, migrates every domain to
    /// its current committed schema and commits representative fixtures.
    pub async fn boot(tag: &str) -> TestResult<Self> {
        Self::boot_inner(tag, None).await
    }

    /// Boots the same disposable app-driven stack pointed at the REAL
    /// GitHub App and REAL model endpoint (`AIOverload-io/factory-smoke`
    /// only; the caller runs the repository preflight first).
    pub async fn boot_live(tag: &str, live: &integrated::LiveFactoryEnv) -> TestResult<Self> {
        let live = integrated::LiveFactoryEnv {
            app_id: live.app_id.clone(),
            installation: live.installation,
            private_key_pem: live.private_key_pem.clone(),
            webhook_secret: live.webhook_secret.clone(),
            model_base_url: live.model_base_url.clone(),
            model: live.model.clone(),
        };
        Self::boot_inner(tag, Some(live)).await
    }

    async fn boot_inner(tag: &str, live: Option<integrated::LiveFactoryEnv>) -> TestResult<Self> {
        let docker = bollard::Docker::connect_with_defaults()?;
        let mut started = Vec::new();
        let (ds, lease) = integrated::boot_datastores(&docker, &mut started, tag).await?;
        let objects = integrated::boot_factory_objects(&lease, tag).await?;
        let sim = github_sim::GithubSim::spawn().await?;
        sim.state
            .installations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(integrated::FACTORY_INSTALLATION);
        let model =
            integrated::FactoryModel::start("fake-factory-model", integrated::FACTORY_PROPOSAL)
                .await?;
        let authority = TokenAuthority::generate()?;
        let (signing_key, signing_public_key) = authority.to_config();
        let containers = started
            .into_iter()
            .map(|c| TrackedContainer {
                name: c.name,
                port: c.port,
            })
            .collect();
        let infra = TestInfra {
            docker,
            containers,
            networks: Vec::new(),
            volumes: Vec::new(),
            pg_admin_url: lease.pg_admin_url(),
            nats_url: ds.nats_url,
            iam_db_url: ds.iam_db_url,
            launcher_db_url: ds.launcher_db_url,
            workflows_db_url: ds.workflows_db_url,
            workitems_db_url: ds.workitems_db_url,
            sandbox_db_url: ds.sandbox_db_url,
            connectors_db_url: ds.connectors_db_url,
            harness_db_url: ds.harness_db_url,
            signing_key,
            signing_public_key,
            temp_dirs: Vec::new(),
        };
        let seed = migrate_and_seed(&infra).await?;
        let logs = install_log_capture();
        Ok(Self {
            infra,
            lease,
            objects,
            sim,
            model,
            seed,
            logs,
            live,
        })
    }

    /// Builds the active app configuration over the snapshot databases.
    pub async fn app_config(
        &self,
        roles: RolesConfig,
        bind: std::net::SocketAddr,
        harness_base: &str,
    ) -> TestResult<AppConfig> {
        let mut config = self.infra.app_config(roles, all_active());
        config.http.bind = bind.to_string();
        config.workitems.reconcile.interval_secs = 1;
        config.launcher.harness_api.url = harness_base.to_string();
        let s3 = aioverload_shared::objects::ObjectStorageConfig {
            endpoint: Some(self.objects.endpoint.clone()),
            bucket: self.objects.bucket.clone(),
            region: None,
            access_key_id: "test-key-id".into(),
            secret_access_key: integrated::FACTORY_S3_SECRET.into(),
            allow_http: true,
            sse_kms_key_id: None,
        };
        config.launcher.artifacts.s3 = Some(s3.clone());
        config.github.objects.s3 = Some(s3);
        let (provider_profile, model_name) = match &self.live {
            Some(live) => {
                config.iam.token.ttl_seconds = 14_400;
                config.launcher.iam.connect_timeout_ms = 15_000;
                config.launcher.iam.timeout_ms = 30_000;
                let github = live.github_config();
                config.github.github.api_base = github.api_base;
                config.github.github.app_id = github.app_id;
                config.github.github.installations = github.installation.to_string();
                config.github.github.private_key = Some(
                    aioverload_connectors::config::Secret::new(github.private_key),
                );
                config.github.github.webhook_secret = Some(
                    aioverload_connectors::config::Secret::new(github.webhook_secret),
                );
                config.github.github.repositories.insert(
                    github.catalog_key,
                    aioverload_connectors::github::config::RepositoryEntry {
                        owner_repo: github.owner_repo,
                        installation: github.installation,
                        base_branch: github.base_branch,
                        import_issues: github.import_issues,
                    },
                );
                (
                    integrated::LIVE_MODEL_PROFILE.to_string(),
                    live.model.clone(),
                )
            }
            None => {
                config.github.github.api_base = self.sim.base.clone();
                config.github.github.app_id = github_sim::SIM_APP_ID.into();
                config.github.github.installations = integrated::FACTORY_INSTALLATION.to_string();
                config.github.github.private_key = Some(
                    aioverload_connectors::config::Secret::new(github_sim::SIM_APP_KEY_PEM),
                );
                config.github.github.webhook_secret = Some(
                    aioverload_connectors::config::Secret::new(integrated::FACTORY_WEBHOOK_SECRET),
                );
                config.github.github.repositories.insert(
                    integrated::FACTORY_CATALOG_KEY.into(),
                    aioverload_connectors::github::config::RepositoryEntry {
                        owner_repo: integrated::FACTORY_REPOSITORY.into(),
                        installation: integrated::FACTORY_INSTALLATION,
                        base_branch: "main".into(),
                        import_issues: false,
                    },
                );
                (
                    FACTORY_MODEL_PROFILE.to_string(),
                    "fake-factory-model".to_string(),
                )
            }
        };
        for (id, tools) in [
            ("ours", vec![]),
            ("story-analyst", vec![]),
            (
                "story-implementer",
                vec![
                    "exec".to_string(),
                    "read_file".to_string(),
                    "write_file".to_string(),
                ],
            ),
        ] {
            let mut profile = HarnessProfile {
                provider_profile: Some(provider_profile.clone()),
                model: Some(model_name.clone()),
                tools,
                ..Default::default()
            };
            profile.manifest.toolsets = vec!["shell".into()];
            config.launcher.profiles.insert(id.into(), profile);
        }
        let iam_pool = aioverload_iam_server::db::connect(&self.infra.iam_db_url).await?;
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM principals WHERE name = 'app-service'")
                .fetch_optional(&iam_pool)
                .await?;
        let service_id = match existing {
            Some(id) => {
                let token = TokenAuthority::from_config(
                    &self.infra.signing_key,
                    &self.infra.signing_public_key,
                )?
                .issue(aioverload_iam::TokenRequest {
                    audience: None,
                    payload_hash: None,
                    subject: id,
                    kind: aioverload_iam::PrincipalKind::Machine,
                    scopes: &["events.agent".into(), "events.run".into()],
                    on_behalf_of: None,
                    ttl: Duration::from_secs(3600),
                })?
                .token;
                config.github.iam.service_token =
                    Some(aioverload_connectors::config::Secret::new(token.clone()));
                config.launcher.sandbox.service_token = Some(token);
                id
            }
            None => self.infra.provision_service_identity(&mut config).await?,
        };
        if self.live.is_some() {
            config.launcher.harness_api.message_timeout_ms = 1_800_000;
            config.launcher.harness_api.service_token =
                config.launcher.sandbox.service_token.clone();
        }
        let store = aioverload_iam_server::db::Store::new(iam_pool);
        store
            .grant_roles(service_id, &["delegation-reader".into()])
            .await?;
        Ok(config)
    }

    /// Boots the separately deployed real harness wired to the app's
    /// guarded sandbox API and either the real model profile (M2b live) or
    /// this test's scripted [`integrated::FactoryModel`] (M2a).
    pub async fn boot_harness(
        &mut self,
        listener: tokio::net::TcpListener,
        app_base: &str,
    ) -> TestResult<(
        String,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )> {
        let rollout_dir =
            std::env::temp_dir().join(format!("app-factory-rollout-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&rollout_dir)?;
        self.infra.temp_dirs.push(rollout_dir.clone());
        let rollout: Arc<dyn aioverload_shared::object_store::ObjectStore> = Arc::new(
            object_store::local::LocalFileSystem::new_with_prefix(&rollout_dir)?,
        );
        let (profile, turn_limits) = match &self.live {
            Some(live) => (
                live.model_profile(),
                aioverload_harness::agent_loop::TurnLimits {
                    max_turn_steps: 12,
                    max_context_tokens: 32_000,
                },
            ),
            None => {
                let model = integrated::IntegratedModel {
                    base_url: self.model.base.clone(),
                    profile_id: FACTORY_MODEL_PROFILE.into(),
                    model: "fake-factory-model".into(),
                };
                (
                    integrated::fake_model_profile(&model),
                    aioverload_harness::agent_loop::TurnLimits {
                        max_turn_steps: 6,
                        max_context_tokens: 16_000,
                    },
                )
            }
        };
        serve_harness(
            &mut self.infra,
            listener,
            app_base,
            profile,
            rollout,
            turn_limits,
        )
        .await
    }

    /// Exchanges the seeded reporter's credentials over HTTP.
    pub async fn reporter(&self, base: &str) -> TestResult<(Api, String)> {
        let response = reqwest::Client::new()
            .post(format!("{base}/v0/tokens/exchange"))
            .json(&json!({
                "username": self.seed.reporter_name,
                "password": self.seed.reporter_password,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("reporter exchange failed: {}", response.text().await?).into());
        }
        let body: Value = response.json().await?;
        let token = body["token"].as_str().expect("a token").to_string();
        Ok((Api::new(base, &token), token))
    }

    /// Lists every Docker resource still carrying the sandbox's managed
    /// label (`io.aioverload.managed=true`) across containers, networks and
    /// volumes.
    pub async fn managed_docker_resources(&self) -> TestResult<Vec<String>> {
        let mut found = Vec::new();
        let filters = std::collections::HashMap::from([(
            "label".to_string(),
            vec![format!(
                "{}=true",
                aioverload_sandbox::isolation::LABEL_MANAGED
            )],
        )]);
        for container in self
            .infra
            .docker
            .list_containers(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(filters.clone()),
                ..Default::default()
            }))
            .await?
        {
            found.push(format!(
                "container:{}",
                container.names.unwrap_or_default().join(",")
            ));
        }
        for network in self
            .infra
            .docker
            .list_networks(Some(bollard::query_parameters::ListNetworksOptions {
                filters: Some(filters.clone()),
            }))
            .await?
        {
            found.push(format!("network:{}", network.name.unwrap_or_default()));
        }
        let volumes = self
            .infra
            .docker
            .list_volumes(Some(bollard::query_parameters::ListVolumesOptions {
                filters: Some(filters),
            }))
            .await?
            .volumes
            .unwrap_or_default();
        for volume in volumes {
            found.push(format!("volume:{}", volume.name));
        }
        Ok(found)
    }

    /// Asserts every run environment ever recorded in this test's launcher
    /// database is gone from Docker, and no managed sandbox label remains
    /// (polling briefly for the launcher's post-commit destroy and Docker
    /// Desktop's list/inspect consistency window).
    pub async fn assert_zero_residue(&self) -> TestResult<()> {
        let pool = PgPool::connect(&self.infra.launcher_db_url).await?;
        let rows: Vec<(Uuid, Uuid)> =
            sqlx::query_as("SELECT id, env_id FROM runs WHERE env_id IS NOT NULL")
                .fetch_all(&pool)
                .await?;
        pool.close().await;
        for (run_id, env_id) in rows {
            let names = EnvNames::of(run_id, env_id);
            super::wait_env_gone(&self.infra.docker, &names, Duration::from_secs(30)).await;
            assert_env_gone(&self.infra.docker, &names).await;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let managed = self.managed_docker_resources().await?;
            if managed.is_empty() {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                panic!(
                    "no Docker resource with the managed sandbox label may survive teardown: {managed:?}"
                );
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

impl Drop for FactoryInfra {
    fn drop(&mut self) {
        // Panic/timeout backstop (the `IntegratedStack::drop` pattern):
        // remove every run environment this test's own launcher database
        // recorded before the suite lease releases the shared Postgres.
        let docker = self.infra.docker.clone();
        let launcher_db_url = self.infra.launcher_db_url.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                runtime.block_on(async move {
                    if let Ok(pool) = PgPool::connect(&launcher_db_url).await {
                        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
                            "SELECT id, env_id FROM runs WHERE env_id IS NOT NULL",
                        )
                        .fetch_all(&pool)
                        .await
                        .unwrap_or_default();
                        pool.close().await;
                        for (run_id, env_id) in rows {
                            let names = EnvNames::of(run_id, env_id);
                            for container in [names.container, names.boot] {
                                let _ = docker
                                    .remove_container(
                                        &container,
                                        Some(
                                            bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                                                .force(true)
                                                .v(true)
                                                .build(),
                                        ),
                                    )
                                    .await;
                            }
                            let _ = docker.remove_network(&names.network).await;
                            let _ = docker
                                .remove_volume(
                                    &names.volume,
                                    None::<bollard::query_parameters::RemoveVolumeOptions>,
                                )
                                .await;
                        }
                    }
                });
            }
        })
        .join();
    }
}

/// A running co-located `aioverload-app` plus its separately served harness.
pub struct RunningFactoryApp {
    /// The app's HTTP base URL.
    pub base: String,
    /// The org-admin token.
    pub admin_token: String,
    /// The org-admin principal id.
    pub admin_id: Uuid,
    /// The assembled app handle (taken on crash/teardown to drain DBOS).
    pub app: Option<App>,
    /// The app's worker group handle, when started.
    pub workers: Option<aioverload_app::roles::AppWorkers>,
    /// The HTTP server task.
    pub server: tokio::task::JoinHandle<()>,
    /// The harness HTTP + command tasks.
    pub harness_tasks: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
    /// The app's service principal id.
    pub service_id: Uuid,
    /// The loopback address the app binds (reused across restarts).
    bind: std::net::SocketAddr,
    /// The separately deployed harness base URL.
    pub harness_base: String,
}

impl RunningFactoryApp {
    /// Boots a co-located `api` + `worker` app over `infra` and publishes
    /// the two committed workflow definitions through the guarded HTTP face.
    pub async fn boot(infra: &mut FactoryInfra) -> TestResult<Self> {
        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let bind = app_listener.local_addr()?;
        let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{bind}");
        let harness_base = format!("http://{}", harness_listener.local_addr()?);
        let (_, harness_server, harness_commands) =
            infra.boot_harness(harness_listener, &base).await?;
        let harness_tasks = (harness_server, harness_commands);
        let (app, workers, server, service_id) =
            start_app(infra, bind, &harness_base, app_listener).await?;
        wait_healthy(&base, Duration::from_secs(15)).await?;
        let (admin_token, admin_id) = exchange_admin(&base).await?;
        grant_service_teardown_role(&infra.infra).await?;
        let admin = Api::new(&base, &admin_token);
        for definition in [REFINEMENT_DEFINITION, IMPL_DEFINITION] {
            let definition: Value = serde_json::from_str(definition)?;
            let (status, body) = admin
                .post("/v0/definitions", &json!({ "definition": definition }))
                .await?;
            if !status.is_success() {
                return Err(format!("definition publish failed: {status} {body}").into());
            }
        }
        Ok(Self {
            base,
            admin_token,
            admin_id,
            app: Some(app),
            workers: Some(workers),
            server,
            harness_tasks,
            service_id,
            bind,
            harness_base,
        })
    }

    /// Restarts the co-located app on the same bind address and stores
    /// after a [`Self::crash`], reusing the live harness.
    pub async fn restart(&mut self, infra: &FactoryInfra) -> TestResult<()> {
        assert!(self.app.is_none(), "the app is already running");
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        let (app, workers, server, service_id) =
            start_app(infra, self.bind, &self.harness_base, listener).await?;
        self.app = Some(app);
        self.workers = Some(workers);
        self.server = server;
        self.service_id = service_id;
        wait_healthy(&self.base, Duration::from_secs(15)).await?;
        grant_service_teardown_role(&infra.infra).await?;
        Ok(())
    }

    /// Simulates a hard app crash: aborts the app's HTTP server and worker
    /// tasks and shuts down DBOS immediately, leaving in-flight workflows
    /// `PENDING`. The separately deployed harness stays up, as in production.
    pub async fn crash(&mut self) {
        self.server.abort();
        let workers = self.workers.take().unwrap_or_default();
        if let Some(app) = self.app.take() {
            app.shutdown(workers).await;
        }
    }

    /// Drains cleanly and asserts zero Docker residue on `infra`.
    pub async fn teardown(mut self, infra: &FactoryInfra) -> TestResult<()> {
        infra.assert_zero_residue().await?;
        self.crash().await;
        self.harness_tasks.0.abort();
        self.harness_tasks.1.abort();
        infra.assert_zero_residue().await
    }
}

impl Drop for RunningFactoryApp {
    fn drop(&mut self) {
        self.server.abort();
        self.harness_tasks.0.abort();
        self.harness_tasks.1.abort();
    }
}

/// Applies every domain's current committed migrations and inserts the
/// representative pre-existing fixtures of the disposable snapshot.
async fn migrate_and_seed(infra: &TestInfra) -> TestResult<SnapshotSeed> {
    let iam_pool = aioverload_iam_server::db::connect(&infra.iam_db_url).await?;
    aioverload_iam_server::db::migrate(&iam_pool).await?;
    let iam_store = aioverload_iam_server::db::Store::new(iam_pool.clone());
    let hasher = aioverload_iam::apikey::KeyHasher::new();

    let reporter_name = "snapshot-reporter".to_string();
    let reporter_password = "snapshot-reporter-synthetic-password".to_string();
    let reporter_id = Uuid::now_v7();
    iam_store
        .create_principal(
            reporter_id,
            "human",
            &reporter_name,
            false,
            Some(&hasher.hash(&reporter_password)?),
            None,
        )
        .await?;
    iam_store
        .grant_scopes(reporter_id, &["events.agent".into(), "events.run".into()])
        .await?;
    let member_id = Uuid::now_v7();
    iam_store
        .create_principal(
            member_id,
            "human",
            "snapshot-member",
            false,
            Some(&hasher.hash("snapshot-member-synthetic-password")?),
            None,
        )
        .await?;
    iam_store
        .grant_scopes(member_id, &["events.agent".into(), "events.run".into()])
        .await?;

    let launcher_pool = aioverload_launcher::state::connect(&infra.launcher_db_url).await?;
    aioverload_launcher::state::migrate(&launcher_pool).await?;
    let wf_pool = aioverload_workflows::store::connect(&infra.workflows_db_url).await?;
    aioverload_workflows::store::migrate(&wf_pool).await?;
    let wi_pool = aioverload_workitems::store::connect(&infra.workitems_db_url).await?;
    aioverload_workitems::store::migrate(&wi_pool).await?;
    let sb_pool = aioverload_sandbox::store::connect(&infra.sandbox_db_url).await?;
    aioverload_sandbox::store::migrate(&sb_pool).await?;
    let conn_pool = aioverload_connectors::store::connect(&infra.connectors_db_url).await?;
    aioverload_connectors::store::migrate(&conn_pool).await?;
    let harness_pool = aioverload_harness::session::connect(&infra.harness_db_url).await?;
    aioverload_harness::session::migrate(&harness_pool).await?;

    let project_id = Uuid::now_v7();
    let epic_id = Uuid::now_v7();
    let done_story_id = Uuid::now_v7();
    let historical_execution_id = Uuid::now_v7();
    let historical_run_id = Uuid::now_v7();
    let base_sha = "1111111111111111111111111111111111111111";
    let historical_input = json!({
        "work_item_id": done_story_id,
        "title": "Historical snapshot story",
        "proposal_body": "already merged before M2a",
        "target_repo": integrated::FACTORY_CATALOG_KEY,
    });

    let mut wi_tx = wi_pool.begin().await?;
    sqlx::query(
        "INSERT INTO projects (id, name, description, owner_id) VALUES ($1, 'Snapshot Platform', 'pre-existing snapshot project', $2)",
    )
    .bind(project_id)
    .bind(reporter_id)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO project_members (project_id, principal_id, added_by) VALUES ($1, $2, $3)",
    )
    .bind(project_id)
    .bind(member_id)
    .bind(reporter_id)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO project_repositories (project_id, key, provider, added_by) VALUES ($1, $2, 'github', $3)",
    )
    .bind(project_id)
    .bind(integrated::FACTORY_CATALOG_KEY)
    .bind(reporter_id)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, description, status, reporter_id, project_id) \
         VALUES ($1, 'epic', 'Snapshot Epic', 'pre-existing epic', 'ready', $2, $3)",
    )
    .bind(epic_id)
    .bind(reporter_id)
    .bind(project_id)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO work_items (id, type_name, parent_id, title, description, status, reporter_id, project_id, target_repo, assignment_seq, implementation_seq, analysis_execution_id, analysis_initiator_id, implementation_job_id, implementation_execution_id, implementation_initiator_id) \
         VALUES ($1, 'story', $2, 'Historical snapshot story', 'already done', 'done', $3, $4, $5, 1, 1, $6, $3, $6, $6, $3)",
    )
    .bind(done_story_id)
    .bind(epic_id)
    .bind(reporter_id)
    .bind(project_id)
    .bind(integrated::FACTORY_CATALOG_KEY)
    .bind(historical_execution_id)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO proposals (id, work_item_id, effect_id, body) VALUES ($1, $2, $3, 'historical proposal')",
    )
    .bind(Uuid::now_v7())
    .bind(done_story_id)
    .bind(aioverload_workitems::ids::step_execution_id(
        historical_execution_id,
        "record-proposal",
    ))
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO implementation_attempts (id, work_item_id, effect_id, execution_id, input, run_id, pr_provider, pr_ref, base_sha, branch) \
         VALUES ($1, $2, $3, $4, $5, $6, 'github', '0', $7, 'aioverload/change-historical')",
    )
    .bind(Uuid::now_v7())
    .bind(done_story_id)
    .bind(aioverload_workitems::ids::step_execution_id(
        historical_execution_id,
        aioverload_workitems::ids::RECORD_IMPLEMENTATION_STEP,
    ))
    .bind(historical_execution_id)
    .bind(&historical_input)
    .bind(historical_run_id)
    .bind(base_sha)
    .execute(&mut *wi_tx)
    .await?;
    sqlx::query(
        "INSERT INTO activity (work_item_id, kind, actor_id, detail) VALUES ($1, 'created', $2, '{\"from\":\"snapshot\"}')",
    )
    .bind(done_story_id)
    .bind(reporter_id)
    .execute(&mut *wi_tx)
    .await?;
    wi_tx.commit().await?;

    sqlx::query(
        "INSERT INTO executions (execution_id, definition_name, definition_version, owner_id, job_id, correlation_id, causation_id, input_hash, initiator_id) \
         VALUES ($1, 'story-implementation', 1, $2, $3, $4, $4, $5, $2)",
    )
    .bind(historical_execution_id.to_string())
    .bind(reporter_id)
    .bind(historical_execution_id)
    .bind(aioverload_workitems::ids::correlation_id(done_story_id))
    .bind(aioverload_events::command::payload_hash(
        serde_json::to_string(&historical_input)?.as_bytes(),
    ))
    .execute(&wf_pool)
    .await?;

    sqlx::query(
        "INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status, service_owned_env, initiator_id, started_at, finished_at) \
         VALUES ($1, $2, 'ours', 'ours', 'historical snapshot run', 'succeeded', true, $2, now(), now())",
    )
    .bind(historical_run_id)
    .bind(reporter_id)
    .execute(&launcher_pool)
    .await?;

    let snapshot_sha = "ab".repeat(32);
    let snapshot_key = format!("connectors/github/snapshots/{snapshot_sha}.tar.gz");
    sqlx::query("INSERT INTO github_snapshots (sha256, key, size_bytes) VALUES ($1, $2, $3)")
        .bind(&snapshot_sha)
        .bind(&snapshot_key)
        .bind(128_i64)
        .execute(&conn_pool)
        .await?;

    for pool in [
        iam_pool,
        launcher_pool,
        wf_pool,
        wi_pool,
        sb_pool,
        conn_pool,
        harness_pool,
    ] {
        pool.close().await;
    }

    Ok(SnapshotSeed {
        reporter_name,
        reporter_password,
        reporter_id,
        project_id,
        member_id,
        epic_id,
        done_story_id,
        historical_execution_id,
        historical_run_id,
    })
}

/// Publishes one guarded NATS command envelope and awaits its correlated
/// reply payload, minting the caller's proof through the app's IAM door.
pub async fn nats_command(
    bus: &EventBus,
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
        return Err(format!("proof mint failed: {}", response.text().await?).into());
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
    let reply = tokio::time::timeout(Duration::from_secs(15), async {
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

/// Counts JetStream messages currently stored across all streams whose
/// subject matches `prefix`.
pub async fn jetstream_subject_count(bus: &EventBus, prefix: &str) -> TestResult<usize> {
    use futures::StreamExt;
    let jetstream = async_nats::jetstream::new(bus.client().clone());
    let mut streams = jetstream.streams();
    let mut count = 0;
    while let Some(info) = streams.next().await {
        let info = info?;
        let mut stream = jetstream.get_stream(&info.config.name).await?;
        for subject in info.config.subjects {
            if subject.starts_with(prefix) {
                count += stream.info().await?.state.messages as usize;
            }
        }
    }
    Ok(count)
}

async fn start_app(
    infra: &FactoryInfra,
    bind: std::net::SocketAddr,
    harness_base: &str,
    listener: tokio::net::TcpListener,
) -> TestResult<(
    App,
    aioverload_app::roles::AppWorkers,
    tokio::task::JoinHandle<()>,
    Uuid,
)> {
    let config = infra
        .app_config(
            RolesConfig {
                api: true,
                worker: true,
            },
            bind,
            harness_base,
        )
        .await?;
    let iam_pool = aioverload_iam_server::db::connect(&infra.infra.iam_db_url).await?;
    let service_id: Uuid =
        sqlx::query_scalar("SELECT id FROM principals WHERE name = 'app-service'")
            .fetch_one(&iam_pool)
            .await?;
    iam_pool.close().await;
    let app = App::assemble(config).await?;
    let router = app.router()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let workers = app.start_workers().await?;
    Ok((app, workers, server, service_id))
}

/// Waits until `run_id` records its sandbox environment and returns the
/// exact Docker resource names.
pub async fn wait_run_env(infra: &FactoryInfra, run_id: Uuid) -> TestResult<EnvNames> {
    let pool = PgPool::connect(&infra.infra.launcher_db_url).await?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let row: Option<(Option<Uuid>,)> = sqlx::query_as("SELECT env_id FROM runs WHERE id = $1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await?;
        if let Some((Some(env_id),)) = row {
            pool.close().await;
            return Ok(EnvNames::of(run_id, env_id));
        }
        if attempt > 900 {
            pool.close().await;
            return Err(format!("run {run_id} never recorded its environment").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Dumps every table in `public` and `dbos` across all seven databases,
/// decoding `bytea` columns as escaped bytes so binary journal payloads
/// are scanned for plaintext secrets too.
pub async fn dump_all_databases(infra: &FactoryInfra) -> TestResult<String> {
    let mut dump = String::new();
    for url in [
        &infra.infra.iam_db_url,
        &infra.infra.launcher_db_url,
        &infra.infra.workflows_db_url,
        &infra.infra.workitems_db_url,
        &infra.infra.sandbox_db_url,
        &infra.infra.connectors_db_url,
        &infra.infra.harness_db_url,
    ] {
        let pool = PgPool::connect(url).await?;
        let tables: Vec<(String, String)> = sqlx::query_as(
            "SELECT table_schema, table_name FROM information_schema.tables \
             WHERE table_schema IN ('public', 'dbos') AND table_type = 'BASE TABLE'",
        )
        .fetch_all(&pool)
        .await?;
        for (schema, table) in tables {
            let columns: Vec<(String, String)> = sqlx::query_as(
                "SELECT column_name, data_type FROM information_schema.columns \
                 WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
            )
            .bind(&schema)
            .bind(&table)
            .fetch_all(&pool)
            .await?;
            let exprs: Vec<String> = columns
                .iter()
                .map(|(name, data_type)| {
                    if data_type == "bytea" {
                        format!("coalesce(encode(\"{name}\", 'escape'), '')")
                    } else {
                        format!("coalesce(\"{name}\"::text, '')")
                    }
                })
                .collect();
            let query = format!(
                "SELECT coalesce(string_agg({}, ' '), '') FROM \"{schema}\".\"{table}\"",
                exprs.join(" || ' ' || ")
            );
            let rows: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
                .fetch_all(&pool)
                .await?;
            for (row,) in rows {
                dump.push_str(&row);
                dump.push('\n');
            }
        }
        pool.close().await;
    }
    Ok(dump)
}

/// Dumps every retained JetStream message payload and header value across
/// all streams on this test's isolated NATS server.
pub async fn dump_jetstream(infra: &FactoryInfra) -> TestResult<String> {
    use futures::StreamExt;
    let bus = EventBus::connect(infra.infra.nats_url.as_str()).await?;
    let jetstream = async_nats::jetstream::new(bus.client().clone());
    let mut streams = jetstream.streams();
    let mut out = String::new();
    while let Some(info) = streams.next().await {
        let info = info?;
        let mut stream = jetstream.get_stream(&info.config.name).await?;
        let state = stream.info().await?.state.clone();
        for sequence in state.first_sequence..=state.last_sequence {
            if let Ok(message) = stream.direct_get(sequence).await {
                out.push_str(&String::from_utf8_lossy(&message.payload));
                for (_, values) in message.headers.iter() {
                    for value in values {
                        out.push_str(value.as_str());
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Dumps every object key and object body in this test's S3 bucket.
pub async fn dump_objects(infra: &FactoryInfra) -> TestResult<String> {
    use futures::StreamExt;
    let mut out = String::new();
    let mut list = infra
        .objects
        .client
        .list(None::<&aioverload_shared::object_store::path::Path>);
    while let Some(entry) = list.next().await {
        let entry = entry?;
        out.push_str(entry.location.as_ref());
        let bytes = infra
            .objects
            .client
            .get(&entry.location)
            .await?
            .bytes()
            .await?;
        out.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok(out)
}

/// Reads every file under the test's temporary runner/rollout directories.
pub fn dump_runner_files(infra: &FactoryInfra) -> TestResult<String> {
    fn walk(dir: &std::path::Path, out: &mut String) -> TestResult<()> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else {
                out.push_str(&path.to_string_lossy());
                out.push('\n');
                out.push_str(&String::from_utf8_lossy(&std::fs::read(&path)?));
                out.push('\n');
            }
        }
        Ok(())
    }
    let mut out = String::new();
    for dir in &infra.infra.temp_dirs {
        walk(dir, &mut out)?;
    }
    Ok(out)
}

/// Polls IAM's audit trail until an audited `deny` for `(action, principal)`
/// is persisted.
pub async fn assert_audit_denial(
    app: &RunningFactoryApp,
    action: &str,
    principal_id: Uuid,
) -> TestResult<Value> {
    let http = reqwest::Client::new();
    for _ in 0..60 {
        let response = http
            .get(format!("{}/v0/audit", app.base))
            .bearer_auth(&app.admin_token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", principal_id.to_string()),
            ])
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            if let Some(entry) = body["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| entry["kind"] == "deny")
            {
                return Ok(entry.clone());
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Err(format!("no audited denial for `{action}` by `{principal_id}`").into())
}

/// Polls IAM's audit trail until the guarded command's `allow` for
/// `(action, service_id, resource, command_id)` is persisted.
pub async fn assert_command_allow_audit(
    app: &RunningFactoryApp,
    action: &str,
    service_id: Uuid,
    resource: &str,
    command_id: Uuid,
) -> TestResult<Value> {
    let http = reqwest::Client::new();
    for _ in 0..60 {
        let response = http
            .get(format!("{}/v0/audit", app.base))
            .bearer_auth(&app.admin_token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", service_id.to_string()),
            ])
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            if let Some(entry) = body["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| {
                    entry["kind"] == "allow"
                        && entry["resource"] == resource
                        && entry["context"]["command_id"] == command_id.to_string()
                })
            {
                return Ok(entry.clone());
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Err(format!(
        "no audited allow for `{action}` on `{resource}` with command `{command_id}` by `{service_id}`"
    )
    .into())
}

/// Disables or re-enables `app-service` through IAM's guarded admin route.
pub async fn set_service_disabled(
    app: &RunningFactoryApp,
    service_id: Uuid,
    disabled: bool,
) -> TestResult<()> {
    let verb = if disabled { "disable" } else { "enable" };
    let response = reqwest::Client::new()
        .post(format!("{}/v0/principals/{service_id}/{verb}", app.base))
        .bearer_auth(&app.admin_token)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("{verb} app-service failed: {}", response.text().await?).into());
    }
    Ok(())
}
