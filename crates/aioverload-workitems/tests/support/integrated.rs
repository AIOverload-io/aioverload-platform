//! The A12 real-launcher stack (ADR-0023 §5): the REAL sandbox, harness and
//! launcher daemons composed in process over real Postgres/NATS containers,
//! with the fake model as the only doubled external service (the vendor API
//! is the other, in `github_sim`). Ported from the launcher's own integrated
//! test composition so the connectors acceptance drives the identical
//! production-real vertical: one labeled delivery → one run carrying the
//! workflow coordinates → one harness turn → one comment.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use aioverload_iam::TokenAuthority;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Container, TestResult, start_container};

/// The admin password of the integrated stack's iam.
pub const ADMIN_PASSWORD: &str = "connectors-itest-admin";
/// The environment variable the fake model profile reads its (dummy)
/// credential from.
pub const MODEL_KEY_ENV: &str = "CONNECTORS_ITEST_MODEL_KEY";
/// The fake model's final text answer — the triage comment the agent step
/// captures and the comment step posts.
pub const ANSWER_TEXT: &str = "the flaky test is a timing race in the retry loop";

/// The exact engine names of one launcher run environment: the toolset and
/// bootstrap containers, the network and the workspace volume — the
/// sandbox's deterministic naming, derived from the run and environment ids.
/// A suite tears down exactly these, never another suite's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvNames {
    /// The toolset container (`aioverload-run-<run_id>-<env_id>-toolset-shell`).
    pub container: String,
    /// The bootstrap container (`aioverload-boot-<env_id>`).
    pub boot: String,
    /// The environment network (`aioverload-net-<env_id>`).
    pub network: String,
    /// The workspace volume (`aioverload-ws-<env_id>`).
    pub volume: String,
}

impl EnvNames {
    /// Computes the names for one run/environment pair.
    fn of(run_id: Uuid, env_id: Uuid) -> Self {
        let hex = env_id.simple();
        EnvNames {
            container: format!("aioverload-run-{run_id}-{hex}-toolset-shell"),
            boot: format!("aioverload-boot-{hex}"),
            network: format!("aioverload-net-{hex}"),
            volume: format!("aioverload-ws-{hex}"),
        }
    }
}

/// Reads every run environment the launcher recorded in this stack's own
/// database — exactly the environments THIS suite created.
async fn query_run_env_names(launcher_db_url: &str) -> TestResult<Vec<EnvNames>> {
    let pool = sqlx::PgPool::connect(launcher_db_url).await?;
    let rows: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT id, env_id FROM runs WHERE env_id IS NOT NULL")
            .fetch_all(&pool)
            .await?;
    pool.close().await;
    Ok(rows
        .into_iter()
        .map(|(run_id, env_id)| EnvNames::of(run_id, env_id))
        .collect())
}

/// Force-removes one container by name, logging (never swallowing) a failure.
async fn remove_container_by_name(docker: &bollard::Docker, name: &str) {
    if let Err(e) = docker
        .remove_container(
            name,
            Some(
                bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                    .force(true)
                    .v(true)
                    .build(),
            ),
        )
        .await
    {
        eprintln!("removing the container {name} failed: {e}");
    }
}

/// Removes one network by name, logging a failure.
async fn remove_network_by_name(docker: &bollard::Docker, name: &str) {
    if let Err(e) = docker.remove_network(name).await {
        eprintln!("removing the network {name} failed: {e}");
    }
}

/// Removes one volume by name, logging a failure.
async fn remove_volume_by_name(docker: &bollard::Docker, name: &str) {
    if let Err(e) = docker
        .remove_volume(name, None::<bollard::query_parameters::RemoveVolumeOptions>)
        .await
    {
        eprintln!("removing the volume {name} failed: {e}");
    }
}

/// Asserts the named environments are gone from the engine — containers,
/// networks and volumes. Scoped to the caller's own names, so a parallel
/// test's environments are neither asserted nor touched.
pub async fn assert_envs_gone(docker: &bollard::Docker, envs: &[EnvNames]) {
    for env in envs {
        assert_gone(
            docker
                .inspect_container(&env.container, None)
                .await
                .map(|_| ()),
            &env.container,
        );
        assert_gone(
            docker.inspect_container(&env.boot, None).await.map(|_| ()),
            &env.boot,
        );
        assert_gone(
            docker.inspect_network(&env.network, None).await.map(|_| ()),
            &env.network,
        );
        assert_gone(
            docker.inspect_volume(&env.volume).await.map(|_| ()),
            &env.volume,
        );
    }
}

/// One resource is gone when the engine answers 404; anything else panics.
fn assert_gone(result: Result<(), bollard::errors::Error>, name: &str) {
    match result {
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => {}
        other => {
            panic!("the environment resource {name} must be gone after teardown, got {other:?}")
        }
    }
}

/// A bearer token and its principal.
pub struct Token {
    /// The opaque PASETO token.
    pub token: String,
    /// The principal id.
    pub principal_id: Uuid,
}

/// The per-service databases and the NATS URL of the integrated stack.
pub struct Datastores {
    /// The iam database URL.
    pub iam_db_url: String,
    /// The launcher database URL.
    pub launcher_db_url: String,
    /// The harness database URL.
    pub harness_db_url: String,
    /// The sandbox database URL.
    pub sandbox_db_url: String,
    /// The connector database URL.
    pub connectors_db_url: String,
    /// The workflows database URL.
    pub workflows_db_url: String,
    /// The workitems database URL.
    pub workitems_db_url: String,
    /// The NATS URL.
    pub nats_url: String,
}

impl Datastores {
    /// The bus options for an in-process service (plain NATS here).
    pub fn service_bus_options(&self) -> TestResult<aioverload_events::BusOptions> {
        Ok(aioverload_events::BusOptions::new(self.nats_url.clone()))
    }
}

/// Boots Postgres and NATS and creates the per-service databases.
pub async fn boot_datastores(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
) -> TestResult<Datastores> {
    // the suffix is the uuid's random tail, never its timestamp prefix: two
    // datastores booting in the same millisecond (parallel tests) must not
    // collide on the container name
    let suffix = Uuid::now_v7().simple().to_string();
    let run = format!("{}-{}", std::process::id(), &suffix[suffix.len() - 12..]);
    let postgres = start_container(
        docker,
        &format!("connectors-itest-pg-{run}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    started.push(postgres);
    let nats = start_container(
        docker,
        &format!("connectors-itest-nats-{run}"),
        "nats:2-alpine",
        "4222/tcp",
        vec![],
        vec!["-js".into()],
    )
    .await?;
    started.push(nats);
    let pg_port = &started[0].port;
    let nats_url = format!("nats://127.0.0.1:{}", started[1].port);

    let admin_pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match sqlx::PgPool::connect(&format!(
                "postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres"
            ))
            .await
            {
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
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    for db in [
        "iam",
        "launcher",
        "harness",
        "sandbox",
        "connectors",
        "workflows",
        "workitems",
    ] {
        let statement = match db {
            "iam" => "CREATE DATABASE iam",
            "launcher" => "CREATE DATABASE launcher",
            "harness" => "CREATE DATABASE harness",
            "sandbox" => "CREATE DATABASE sandbox",
            "connectors" => "CREATE DATABASE connectors",
            "workflows" => "CREATE DATABASE workflows",
            "workitems" => "CREATE DATABASE workitems",
            _ => unreachable!("the database set is fixed"),
        };
        sqlx::query(statement).execute(&admin_pool).await?;
    }
    admin_pool.close().await;
    let base = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}");
    Ok(Datastores {
        iam_db_url: format!("{base}/iam"),
        launcher_db_url: format!("{base}/launcher"),
        harness_db_url: format!("{base}/harness"),
        sandbox_db_url: format!("{base}/sandbox"),
        connectors_db_url: format!("{base}/connectors"),
        workflows_db_url: format!("{base}/workflows"),
        workitems_db_url: format!("{base}/workitems"),
        nats_url,
    })
}

/// The iam pieces the integrated stack needs.
pub struct IamParts {
    /// The iam API base URL.
    pub iam_base: String,
    /// The iam server task.
    pub iam_server: tokio::task::JoinHandle<TestResult<()>>,
    /// The iam database pool.
    pub iam_pool: sqlx::PgPool,
    /// The token authority.
    pub authority: Arc<TokenAuthority>,
    /// The platform token public key.
    pub signing_public: String,
    /// The org-admin token.
    pub admin: Token,
}

/// Boots iam and its database.
pub async fn boot_iam(datastores: &Datastores) -> TestResult<IamParts> {
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, SERVICE_NAME, ServerAudit};

    let pool = aioverload_iam_server::db::connect(&datastores.iam_db_url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let iam_pool = pool.clone();
    let store = aioverload_iam_server::db::Store::new(pool);

    let authority = TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = datastores.iam_db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 1000;
    config.nats.url = Some(datastores.nats_url.clone());
    config.validate()?;

    let authority = Arc::new(authority);
    let publisher = aioverload_iam::audit::AuditPublisher::new(
        EventBus::connect(datastores.service_bus_options()?).await?,
        SERVICE_NAME,
    );
    let tokens = authority.clone();
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), Some(publisher)));
    let state = Arc::new(IamState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
        None,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    if !state.store.has_org_admin().await? {
        let hash = state.hasher.hash(ADMIN_PASSWORD)?;
        let id = Uuid::now_v7();
        state
            .store
            .create_principal(id, "human", "admin", false, Some(&hash), None)
            .await?;
        state
            .store
            .grant_roles(id, &["org-admin".to_string()])
            .await?;
        // the admin is the launcher's service identity: it holds the
        // delegation scopes the run pipeline mints with
        state
            .store
            .grant_scopes(id, &["events.agent".to_string(), "events.run".to_string()])
            .await?;
    }
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    let iam_router = aioverload_iam_server::router(state.clone())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let iam_server = tokio::spawn(async move {
        axum::serve(
            listener,
            iam_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the iam server failed: {e}"))?;
        Ok(())
    });
    let iam_base = format!("http://{addr}");
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/tokens/exchange"))
        .json(&json!({ "username": "admin", "password": ADMIN_PASSWORD }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the admin exchange failed: {}", response.text().await?).into());
    }
    let body: Value = response.json().await?;
    let admin = Token {
        token: body["token"].as_str().expect("a token").to_string(),
        principal_id: body["principal_id"].as_str().expect("an id").parse()?,
    };
    Ok(IamParts {
        iam_base,
        iam_server,
        iam_pool,
        authority,
        signing_public,
        admin,
    })
}

/// A served router on an ephemeral port.
pub struct ServedRouter {
    /// The base URL.
    pub base: String,
    /// The server task.
    pub task: tokio::task::JoinHandle<TestResult<()>>,
}

/// Serves one assembled router with `ConnectInfo`, like the daemons.
pub async fn serve_router(router: axum::Router) -> TestResult<ServedRouter> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
        Ok(())
    });
    Ok(ServedRouter {
        base: format!("http://{addr}"),
        task,
    })
}

/// Boots the REAL sandbox daemon in process over the container engine.
pub async fn boot_real_sandbox(
    iam: &IamParts,
    datastores: &Datastores,
) -> TestResult<(ServedRouter, tokio::task::JoinHandle<()>)> {
    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let events = aioverload_sandbox::events::EnvEvents::connected(bus.clone());
    let orchestrator = aioverload_sandbox::orchestrator::Orchestrator::connect(
        aioverload_sandbox::toolsets::ToolsetCatalog::with_extras(Vec::new())?,
        aioverload_sandbox::services::ServiceCatalog::with_extras(Vec::new())?,
    )
    .await?;
    let idem_store =
        aioverload_sandbox::store::Store::connect_and_migrate(&datastores.sandbox_db_url).await?;

    let (schema, policies) = aioverload_sandbox::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_sandbox::guard::SERVICE),
    );
    let timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let guard_state = Arc::new(
        aioverload_sandbox::guard::GuardState::new(
            aioverload_sandbox::openapi::contracts()?,
            aioverload_sandbox::guard::TokenVerifier::from_public_key(&iam.signing_public)?,
            aioverload_sandbox::guard::IamPrincipalSource::new(
                &iam.iam_base,
                timeouts.0,
                timeouts.1,
            )?,
            aioverload_sandbox::guard::IamDelegationSource::new(
                &iam.iam_base,
                timeouts.0,
                timeouts.1,
            )?,
            authorizer.clone(),
            audit,
            aioverload_sandbox::guard::public_routes(),
        )
        .attributes(Some(Arc::new(orchestrator.clone()))),
    );
    let app_state = Arc::new(aioverload_sandbox::http::AppState::new(
        orchestrator.clone(),
        events.clone(),
        idem_store.clone(),
    ));
    let served = serve_router(aioverload_sandbox::http::router(app_state, guard_state)).await?;
    let command_guard = Arc::new(aioverload_sandbox::commands::assemble_guard(
        aioverload_sandbox::guard::TokenVerifier::from_public_key(&iam.signing_public)?,
        aioverload_sandbox::guard::IamDelegationSource::new(&iam.iam_base, timeouts.0, timeouts.1)?,
        authorizer,
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_sandbox::guard::SERVICE),
        idem_store.clone(),
        orchestrator.clone(),
        aioverload_sandbox::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_sandbox::guard::SERVICE,
        ),
        aioverload_sandbox::guard::SERVICE,
    ));
    let command_handler = Arc::new(aioverload_sandbox::commands::CommandHandler::new(
        idem_store,
        orchestrator,
        events,
        aioverload_sandbox::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_sandbox::guard::SERVICE,
        ),
    ));
    let command_task = aioverload_sandbox::commands::serve_durable(
        command_guard,
        command_handler,
        bus,
        aioverload_sandbox::commands::DEFAULT_STREAM,
        aioverload_sandbox::commands::DEFAULT_GROUP,
    )
    .await?;
    Ok((served, command_task))
}

/// The local model endpoint the integrated scenario points the harness at.
pub struct IntegratedModel {
    /// The fake OpenAI-compatible endpoint's base URL.
    pub base_url: String,
    /// The model profile id configured into the harness's model registry.
    pub profile_id: String,
    /// The model name the session names.
    pub model: String,
}

/// Boots the REAL harness daemon in process behind its FF1 guard.
pub async fn boot_real_harness(
    iam: &IamParts,
    datastores: &Datastores,
    sandbox_base: &str,
    model: &IntegratedModel,
) -> TestResult<(
    ServedRouter,
    aioverload_harness::session::SessionStore,
    tokio::task::JoinHandle<()>,
)> {
    // rig's openai dialect demands a credential read from the environment;
    // this test binary runs a single scenario, so the set is safe.
    unsafe { std::env::set_var(MODEL_KEY_ENV, "integrated-test-key") };

    let pool = aioverload_harness::session::connect(&datastores.harness_db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = aioverload_harness::session::SessionStore::new(pool);

    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let rollout_dir =
        std::env::temp_dir().join(format!("connectors-itest-rollout-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&rollout_dir)?;
    let local = object_store::local::LocalFileSystem::new_with_prefix(&rollout_dir)?;
    let events = Arc::new(aioverload_harness::session::SessionEvents::connected(
        store.clone(),
        bus.clone(),
        Some(aioverload_harness::session::RolloutLog::new(local)),
    ));

    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let registry = Arc::new(aioverload_harness::tools::ToolRegistry::new(
        catalog,
        mcp,
        Some(aioverload_harness::tools::SandboxBackend::Http(
            sandbox_base.to_string(),
        )),
        60,
    ));
    let routes = aioverload_harness::openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let command_authorizer = authorizer.clone();
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_harness::guard::SERVICE),
    );
    let gate = aioverload_harness::permissions::ToolGate::new(authorizer.clone(), audit.clone());

    let timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let guard_state = Arc::new(
        aioverload_harness::guard::GuardState::new(
            aioverload_harness::openapi::contracts()?,
            aioverload_harness::guard::TokenVerifier::from_public_key(&iam.signing_public)?,
            aioverload_harness::guard::IamPrincipalSource::new(
                &iam.iam_base,
                timeouts.0,
                timeouts.1,
            )?,
            aioverload_harness::guard::IamDelegationSource::new(
                &iam.iam_base,
                timeouts.0,
                timeouts.1,
            )?,
            authorizer,
            audit,
            aioverload_harness::guard::public_routes(),
        )
        .attributes(Some(Arc::new(
            aioverload_harness::guard::SessionAttributeResolver::new(store.clone()),
        ))),
    );

    let profile = aioverload_harness::providers::ModelProfile {
        id: model.profile_id.clone(),
        description: "the integrated test's local OpenAI-compatible fake".to_string(),
        reference_prefix: "openai".to_string(),
        api_key_env: Some(MODEL_KEY_ENV.to_string()),
        base_url: Some(model.base_url.clone()),
        base_url_required: true,
    };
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
        aioverload_harness::agent_loop::TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 8_000,
        },
    ));
    let replies = aioverload_harness::commands::ReplyPublisher::new(
        bus.clone(),
        aioverload_harness::guard::SERVICE,
    );
    let command_guard = Arc::new(aioverload_harness::commands::assemble_guard(
        aioverload_harness::guard::TokenVerifier::from_public_key(&iam.signing_public)?,
        aioverload_harness::guard::IamDelegationSource::new(&iam.iam_base, timeouts.0, timeouts.1)?,
        command_authorizer,
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), aioverload_harness::guard::SERVICE),
        store.clone(),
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
    let served = serve_router(aioverload_harness::http::router(state, guard_state)).await?;
    Ok((served, store, command_task))
}

/// The launcher's guard over the real iam ports.
fn launcher_guard(
    iam_base: &str,
    signing_public: &str,
    launcher_store: &aioverload_launcher::state::Store,
    bus: &EventBus,
) -> TestResult<Arc<aioverload_launcher::guard::GuardState>> {
    let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> =
        Arc::new(aioverload_iam::audit::AuditPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ));
    let read_timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    Ok(Arc::new(
        aioverload_launcher::guard::GuardState::new(
            aioverload_launcher::openapi::contracts()?,
            aioverload_launcher::guard::TokenVerifier::from_public_key(signing_public)?,
            aioverload_launcher::guard::IamPrincipalSource::new(
                iam_base,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            aioverload_launcher::guard::IamDelegationSource::new(
                iam_base,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            authorizer,
            audit,
            aioverload_launcher::guard::public_routes(),
        )
        .attributes(Some(Arc::new(
            aioverload_launcher::guard::RunAttributeResolver::new(launcher_store.clone()),
        ))),
    ))
}

/// Builds the launcher daemon over its configuration and serves the guarded
/// router plus the NATS command face.
pub async fn boot_launcher(
    launcher_config: aioverload_launcher::config::LauncherConfig,
    launcher_store: aioverload_launcher::state::Store,
    iam_base: &str,
    signing_public: &str,
    datastores: &Datastores,
    object_store: Arc<aioverload_shared::object_store::memory::InMemory>,
) -> TestResult<(
    String,
    tokio::task::JoinHandle<TestResult<()>>,
    tokio::task::JoinHandle<()>,
)> {
    let registry =
        aioverload_launcher::config::HarnessRegistry::assemble(&launcher_config.catalog)?;
    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let guard_state = launcher_guard(iam_base, signing_public, &launcher_store, &bus)?;
    let read_timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let iam_client =
        aioverload_launcher::IamClient::new(iam_base, read_timeouts.0, read_timeouts.1)?;
    let _command_config = launcher_config.commands.clone();
    let command_token = launcher_config.sandbox.service_token.clone();
    let command_stream = launcher_config.commands.stream.clone();
    let command_durable = launcher_config.commands.durable.clone();
    let launcher = aioverload_launcher::launch::Launcher::new(
        launcher_store.clone(),
        iam_client,
        registry,
        Arc::new(launcher_config),
        aioverload_launcher::launch::LauncherEvents::connected(bus.clone()),
        Some(aioverload_launcher::artifacts::Artifacts::new(
            object_store,
            "test",
        )),
    );
    let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let command_guard = Arc::new(aioverload_launcher::commands::assemble_guard(
        aioverload_launcher::guard::TokenVerifier::from_public_key(signing_public)?,
        aioverload_launcher::guard::IamDelegationSource::new(
            iam_base,
            read_timeouts.0,
            read_timeouts.1,
        )?,
        authorizer,
        aioverload_iam::audit::AuditPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ),
        launcher_store,
        aioverload_launcher::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ),
        aioverload_launcher::guard::SERVICE,
    ));
    let handler = Arc::new(aioverload_launcher::commands::CommandHandler::new(
        launcher.clone(),
        command_token,
        aioverload_launcher::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ),
    ));
    let command_task = aioverload_launcher::commands::serve_durable(
        command_guard,
        handler,
        bus.clone(),
        &command_stream,
        &command_durable,
    )
    .await?;
    let app_state = Arc::new(aioverload_launcher::http::AppState { launcher });
    let router = aioverload_launcher::http::router(app_state, guard_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let daemon = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the launcher daemon failed: {e}"))?;
        Ok(())
    });
    Ok((format!("http://{addr}"), daemon, command_task))
}

/// The launcher configuration for the integrated stack: the committed
/// catalog, the real sandbox and harness, the admin-minted teardown token.
pub fn test_config(
    iam_base: &str,
    nats_url: &str,
    sandbox_base: &str,
    harness_base: &str,
    signing_public: &str,
    db_url: &str,
) -> aioverload_launcher::config::LauncherConfig {
    use aioverload_launcher::config::{CatalogConfig, LauncherConfig};
    let mut config = LauncherConfig::default();
    config.iam.url = iam_base.to_string();
    config.iam.delegation_scopes = vec!["events.agent".to_string()];
    config.events.nats_url = Some(nats_url.to_string());
    config.guard.token_public_key = signing_public.to_string();
    config.db.url = db_url.to_string();
    config.sandbox.url = sandbox_base.to_string();
    config.sandbox.transport = aioverload_launcher::config::SandboxTransport::Http;
    config.harness_api.url = harness_base.to_string();
    config.harness_api.transport = aioverload_launcher::config::HarnessTransport::Http;
    config.harness_api.service_token = Some("connectors-itest-service-token".to_string());
    config.harness_api.stop_timeout_ms = 2_000;
    config.harness_api.stop_grace_ms = 50;
    config.catalog = CatalogConfig::default();
    // the committed catalog loads relative to the cwd by default; from the
    // connectors crate that path does not resolve, so point it at the
    // launcher's committed catalog explicitly
    config.catalog.file = Some(std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../aioverload-launcher/catalog/harnesses.toml"
    )));
    let mut profile = aioverload_launcher::config::HarnessProfile::default();
    profile.manifest.toolsets = vec!["shell".to_string()];
    config.profiles.insert("ours".to_string(), profile);
    // the triage definition's agent step names the tool-less `github-triage`
    // profile (the design's dedicated triage profile)
    let mut triage = aioverload_launcher::config::HarnessProfile::default();
    triage.manifest.toolsets = vec!["shell".to_string()];
    config.profiles.insert("github-triage".to_string(), triage);
    // the story-refinement definition's agent step names the tool-less
    // `story-analyst` profile
    let mut analyst = aioverload_launcher::config::HarnessProfile::default();
    analyst.manifest.toolsets = vec!["shell".to_string()];
    config.profiles.insert("story-analyst".to_string(), analyst);
    config
}

/// The fake model's shared state: the recorded request bodies and the call
/// counter.
pub struct FakeModelState {
    /// The model name.
    pub model: String,
    /// The call counter.
    pub calls: std::sync::atomic::AtomicUsize,
    /// The recorded request bodies.
    pub requests: std::sync::Mutex<Vec<Value>>,
    /// The opt-in response gate: `true` holds every response until release.
    /// Ungated (`false`) by default, so the other tests are unaffected.
    gate: tokio::sync::watch::Sender<bool>,
}

/// The local OpenAI-compatible endpoint: speaks the Responses API as
/// streamed SSE, answering every call with the triage text.
pub struct FakeModel {
    /// The base URL.
    pub base: String,
    /// The server task.
    pub task: tokio::task::JoinHandle<()>,
    /// The shared state.
    pub state: Arc<FakeModelState>,
}

impl FakeModel {
    /// Boots the endpoint on an ephemeral port.
    pub async fn start(model: &str) -> TestResult<Self> {
        let (gate, _rx) = tokio::sync::watch::channel(false);
        let state = Arc::new(FakeModelState {
            model: model.to_string(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            requests: std::sync::Mutex::new(Vec::new()),
            gate,
        });
        let route_state = state.clone();
        let app = axum::Router::new().route(
            "/responses",
            axum::routing::post(move |body: String| {
                let state = route_state.clone();
                async move { sse_response(&state, &body).await }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(FakeModel {
            base: format!("http://{addr}"),
            task,
            state,
        })
    }

    /// The bodies of every chat-completion request the harness made.
    pub fn requests(&self) -> Vec<Value> {
        self.state.requests.lock().expect("the requests").clone()
    }

    /// Arms the response gate: every subsequent model call is recorded (the
    /// request and the counter are unchanged) but its response is HELD, so a
    /// run that depends on it stays open. Deterministic — no sleeping.
    pub fn arm(&self) {
        self.state.gate.send_replace(true);
    }

    /// Releases the gate: held and subsequent responses flow again. A future
    /// GRACEFUL teardown (one that stops runs and so waits for their turn to
    /// complete) must release the gate first; the Drop-guard cleanup never
    /// waits on the model, so the panic path does not.
    pub fn release(&self) {
        self.state.gate.send_replace(false);
    }
}

/// One SSE frame per chunk, `data: [DONE]` at the end.
fn sse_frames(chunks: Vec<String>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(8);
    tokio::spawn(async move {
        for (index, chunk) in chunks.iter().enumerate() {
            if index > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let frame = format!("data: {chunk}\n\n");
            if tx.send(Ok(frame.into_bytes())).await.is_err() {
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

/// The Responses-API SSE answer: the triage text, every call.
async fn sse_response(state: &FakeModelState, body: &str) -> axum::response::Response {
    let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    state.requests.lock().expect("the requests").push(request);
    state
        .calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // the opt-in gate: while armed, the response is held (the request and the
    // counter above are recorded unchanged), keeping the caller's run open
    let mut gate = state.gate.subscribe();
    while *gate.borrow() {
        if gate.changed().await.is_err() {
            break;
        }
    }
    let message = json!({
        "type": "message",
        "id": "msg_itest_1",
        "role": "assistant",
        "status": "completed",
        "content": [{ "type": "output_text", "text": ANSWER_TEXT, "annotations": [] }],
    });
    let item_done = json!({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": message,
    })
    .to_string();
    let terminal = json!({
        "type": "response.completed",
        "response": {
            "id": "resp_itest",
            "object": "response",
            "created_at": 1_700_000_000,
            "status": "completed",
            "model": state.model,
            "output": [message],
            "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
        },
    })
    .to_string();
    sse_frames(vec![item_done, terminal])
}

/// The whole REAL stack for A12: datastores, iam, the real sandbox, the
/// real harness, and the real launcher.
pub struct IntegratedStack {
    /// The iam API base URL.
    pub iam_base: String,
    /// The org-admin token.
    pub admin: Token,
    /// The launcher HTTP base URL (the workflows agent step's read face).
    pub launcher_base: String,
    /// The sandbox HTTP base URL.
    pub sandbox_base: String,
    /// The harness HTTP base URL.
    pub harness_base: String,
    /// The Docker client.
    pub docker: bollard::Docker,
    /// The started containers.
    pub containers: Vec<Container>,
    /// The launcher store.
    pub launcher_store: aioverload_launcher::state::Store,
    /// The launcher database pool.
    pub launcher_pool: sqlx::PgPool,
    /// The workflows database pool (the execution assertions).
    pub workflows_pool: sqlx::PgPool,
    /// The workitems database pool (the item assertions).
    pub workitems_pool: sqlx::PgPool,
    /// The NATS URL.
    pub nats_url: String,
    /// The bus.
    pub bus: EventBus,
    /// The platform token public key.
    pub signing_public: String,
    /// The launcher database URL.
    pub launcher_db_url: String,
    /// The workflows database URL.
    pub workflows_db_url: String,
    /// The workitems database URL.
    pub workitems_db_url: String,
    /// The connector database URL.
    pub connectors_db_url: String,
    /// The iam database pool.
    pub iam_pool: sqlx::PgPool,
    /// The token authority.
    pub authority: Arc<TokenAuthority>,
    /// The serve tasks.
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// Wraps a `TestResult` task as a unit task for the shared teardown vec.
fn unit_task(handle: tokio::task::JoinHandle<TestResult<()>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = handle.await;
    })
}

impl IntegratedStack {
    /// Creates a machine principal with an API key and returns its token.
    pub async fn create_machine(&self, name: &str, scopes: &[&str]) -> TestResult<String> {
        let http = reqwest::Client::new();
        let response = http
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin.token)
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
            .bearer_auth(&self.admin.token)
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
        let response = http
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&json!({ "api_key": api_key }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the exchange failed: {}", response.text().await?).into());
        }
        Ok(response.json::<Value>().await?["token"]
            .as_str()
            .expect("a token")
            .to_string())
    }

    /// Creates a human principal with a password and returns its token and id.
    pub async fn create_human(&self, name: &str, password: &str) -> TestResult<(String, Uuid)> {
        let http = reqwest::Client::new();
        let response = http
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin.token)
            .json(&json!({ "kind": "human", "name": name, "password": password }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("the human creation failed: {}", response.text().await?).into());
        }
        let response = http
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&json!({ "username": name, "password": password }))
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

    /// Grants a role to a principal by name (the service fixtures' role
    /// wiring — e.g. the workitems service's `delegation-reader`).
    pub async fn grant_role(&self, name: &str, role: &str) -> TestResult<()> {
        let id: Uuid = sqlx::query_scalar("SELECT id FROM principals WHERE name = $1")
            .bind(name)
            .fetch_one(&self.iam_pool)
            .await?;
        aioverload_iam_server::db::Store::new(self.iam_pool.clone())
            .grant_roles(id, &[role.to_string()])
            .await?;
        Ok(())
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
        let claims = aioverload_iam::token::TokenVerifier::from_public_key(&self.signing_public)?
            .verify(delegator_token)?;
        let mut held: Vec<String> = scopes.iter().map(|scope| scope.to_string()).collect();
        held.push("events.run".to_string());
        held.sort();
        held.dedup();
        aioverload_iam_server::db::Store::new(self.iam_pool.clone())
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

    /// Every run environment this stack's launcher recorded, by exact engine
    /// name — the set the teardown must leave nothing of.
    pub async fn run_env_names(&self) -> TestResult<Vec<EnvNames>> {
        let rows: Vec<(Uuid, Uuid)> =
            sqlx::query_as("SELECT id, env_id FROM runs WHERE env_id IS NOT NULL")
                .fetch_all(&self.launcher_pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(run_id, env_id)| EnvNames::of(run_id, env_id))
            .collect())
    }

    /// Tears the stack down (the Drop guard does the work), then asserts
    /// every run environment it created is gone from the engine.
    pub async fn teardown_asserting_no_envs(self) -> TestResult<()> {
        let envs = self.run_env_names().await?;
        let docker = self.docker.clone();
        drop(self);
        assert_envs_gone(&docker, &envs).await;
        Ok(())
    }

    /// Tears the stack down (containers).
    pub async fn teardown(self) {
        drop(self);
    }
}

impl Drop for IntegratedStack {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        // The cleanup for both ends: the explicit teardown drops the stack, a
        // panic unwinds through it — either way the run environments and the
        // infrastructure containers are removed here. Drop cannot await, so a
        // dedicated thread runs its own runtime and this thread joins it.
        let docker = self.docker.clone();
        let launcher_db_url = self.launcher_db_url.clone();
        let infra_names: Vec<String> = self.containers.iter().map(|c| c.name.clone()).collect();
        let done = std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                let docker = match docker.negotiate_version().await {
                    Ok(docker) => docker,
                    Err(e) => {
                        eprintln!("negotiating the engine version for the cleanup failed: {e}");
                        return;
                    }
                };
                // the run environments THIS suite created, from its own launcher
                // database — never another suite's
                match query_run_env_names(&launcher_db_url).await {
                    Ok(envs) => {
                        for env in &envs {
                            remove_container_by_name(&docker, &env.container).await;
                            remove_container_by_name(&docker, &env.boot).await;
                            remove_network_by_name(&docker, &env.network).await;
                            remove_volume_by_name(&docker, &env.volume).await;
                        }
                    }
                    Err(e) => eprintln!("reading the run environments for cleanup failed: {e}"),
                }
                for name in &infra_names {
                    remove_container_by_name(&docker, name).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the cleanup thread panicked");
        }
    }
}

/// Boots the whole REAL stack for A12.
pub async fn boot_integrated_stack(
    docker: &bollard::Docker,
    model: &IntegratedModel,
) -> TestResult<IntegratedStack> {
    let mut started = Vec::new();
    let datastores = boot_datastores(docker, &mut started).await?;
    let iam = boot_iam(&datastores).await?;
    let (sandbox, sandbox_command_task) = boot_real_sandbox(&iam, &datastores).await?;
    let (harness, _harness_store, harness_command_task) =
        boot_real_harness(&iam, &datastores, &sandbox.base, model).await?;

    let launcher_pool = aioverload_launcher::state::connect(&datastores.launcher_db_url).await?;
    aioverload_launcher::state::migrate(&launcher_pool).await?;
    let launcher_store = aioverload_launcher::state::Store::new(launcher_pool.clone());
    let object_store = Arc::new(aioverload_shared::object_store::memory::InMemory::new());

    let mut launcher_config = test_config(
        &iam.iam_base,
        &datastores.nats_url,
        &sandbox.base,
        &harness.base,
        &iam.signing_public,
        &datastores.launcher_db_url,
    );
    launcher_config.sandbox.service_token = Some(iam.admin.token.clone());
    let ours = launcher_config
        .profiles
        .get_mut("ours")
        .expect("the ours profile");
    ours.provider_profile = Some(model.profile_id.clone());
    ours.model = Some(model.model.clone());
    ours.tools = vec!["exec".to_string()];
    ours.manifest.toolsets = vec!["shell".to_string()];
    // the triage profile drives the same fake model, tool-less (the design's
    // dedicated triage profile)
    let triage = launcher_config
        .profiles
        .get_mut("github-triage")
        .expect("the github-triage profile");
    triage.provider_profile = Some(model.profile_id.clone());
    triage.model = Some(model.model.clone());
    triage.tools = vec![];
    triage.manifest.toolsets = vec!["shell".to_string()];
    let analyst = launcher_config
        .profiles
        .get_mut("story-analyst")
        .expect("the story-analyst profile");
    analyst.provider_profile = Some(model.profile_id.clone());
    analyst.model = Some(model.model.clone());
    analyst.tools = vec![];
    analyst.manifest.toolsets = vec!["shell".to_string()];
    let (launcher_base, daemon, command_task) = boot_launcher(
        launcher_config,
        launcher_store.clone(),
        &iam.iam_base,
        &iam.signing_public,
        &datastores,
        object_store.clone(),
    )
    .await?;

    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let workflows_pool = sqlx::PgPool::connect(&datastores.workflows_db_url).await?;
    let workitems_pool = sqlx::PgPool::connect(&datastores.workitems_db_url).await?;
    Ok(IntegratedStack {
        iam_base: iam.iam_base.clone(),
        admin: iam.admin,
        launcher_base,
        sandbox_base: sandbox.base,
        harness_base: harness.base,
        docker: docker.clone(),
        containers: started,
        launcher_store,
        launcher_pool,
        workflows_pool,
        workitems_pool,
        nats_url: datastores.nats_url.clone(),
        bus,
        signing_public: iam.signing_public.clone(),
        launcher_db_url: datastores.launcher_db_url.clone(),
        workflows_db_url: datastores.workflows_db_url.clone(),
        workitems_db_url: datastores.workitems_db_url.clone(),
        connectors_db_url: datastores.connectors_db_url.clone(),
        iam_pool: iam.iam_pool,
        authority: iam.authority,
        tasks: vec![
            unit_task(sandbox.task),
            sandbox_command_task,
            unit_task(harness.task),
            harness_command_task,
            unit_task(daemon),
            command_task,
            unit_task(iam.iam_server),
        ],
    })
}
