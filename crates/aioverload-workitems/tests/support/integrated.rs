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
use aioverload_shared::object_store::ObjectStoreExt;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Api, Container, TestResult, start_container};

/// The admin password of the integrated stack's iam.
pub const ADMIN_PASSWORD: &str = "connectors-itest-admin";
/// The environment variable the fake model profile reads its (dummy)
/// credential from.
pub const MODEL_KEY_ENV: &str = "CONNECTORS_ITEST_MODEL_KEY";
/// The fake model's final text answer — the refinement proposal the agent
/// step captures and the record-proposal step files.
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
    pub fn of(run_id: Uuid, env_id: Uuid) -> Self {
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
pub async fn remove_container_by_name(docker: &bollard::Docker, name: &str) {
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
pub async fn remove_network_by_name(docker: &bollard::Docker, name: &str) {
    if let Err(e) = docker.remove_network(name).await {
        eprintln!("removing the network {name} failed: {e}");
    }
}

/// Removes one volume by name, logging a failure.
pub async fn remove_volume_by_name(docker: &bollard::Docker, name: &str) {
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

/// The per-service databases and the NATS URL of the integrated stack —
/// every database name carries the test's tag on the process-shared
/// Postgres; NATS stays per test.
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

// ---------------------------------------------------------------------------
// The suite lease: ONE Postgres and ONE SeaweedFS per test-binary process.
// NATS stays per test — its fixed stream/durable names would cross-deliver
// between parallel tests. Isolation is unchanged: every test owns seven
// uniquely-named databases and one uniquely-named bucket, all dying with
// the shared containers (never a DROP DATABASE raced against live pools).
// ---------------------------------------------------------------------------

/// Validates the per-test tag suffixing the seven database names and the
/// bucket: a strict lowercase alphanumeric token (bucket-safe; the SQL
/// identifiers are quoted regardless).
fn validate_tag(tag: &str) -> TestResult<()> {
    let valid = !tag.is_empty()
        && tag.len() <= 12
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if !valid {
        return Err(format!("the suite tag `{tag}` must be 1-12 lowercase alphanumerics").into());
    }
    Ok(())
}

/// The process-shared suite infrastructure: one Postgres and one SeaweedFS
/// container for the whole test-binary process, with exact pid+uuid names
/// (never prefix-pruned).
struct SharedInfra {
    /// The shared Postgres container.
    pg: Container,
    /// The shared SeaweedFS container.
    s3: Container,
    /// The Docker client for the Drop.
    docker: bollard::Docker,
}

impl SharedInfra {
    /// The admin URL of the shared Postgres.
    fn pg_admin_url(&self) -> String {
        format!(
            "postgres://postgres:postgres@127.0.0.1:{}/postgres",
            self.pg.port
        )
    }

    /// The S3 endpoint of the shared SeaweedFS.
    fn s3_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.s3.port)
    }
}

impl Drop for SharedInfra {
    fn drop(&mut self) {
        // Drop cannot await: a dedicated thread runs its own runtime and
        // this thread joins it (the IntegratedStack pattern). Exactly the
        // two tracked containers are removed, on success, on a test panic
        // (the unwind drops the last lease) and on a filtered single-test
        // run alike; SIGKILL remains the documented exception no
        // in-process guard survives.
        let docker = self.docker.clone();
        let names = [self.pg.name.clone(), self.s3.name.clone()];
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
                for name in &names {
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

/// The registered shared pair and its live lease count. The fast path and
/// the last-release check run under the same std mutex, so an acquirer
/// either clones a live pair or boots a fresh one — never a torn-down one.
struct SharedSlot {
    /// The shared pair.
    infra: Arc<SharedInfra>,
    /// The live leases on it.
    leases: usize,
}

/// The process-wide slot of the shared infrastructure.
static SHARED_INFRA: std::sync::Mutex<Option<SharedSlot>> = std::sync::Mutex::new(None);

/// Serializes the async boot of the shared pair (never held on the fast
/// path, so a boot never blocks the other tests' acquires).
static SHARED_BOOT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One test's lease on the shared Postgres/SeaweedFS. Dropping the last
/// lease of the process takes the pair out of the slot under the mutex and
/// its Drop removes exactly the two tracked containers.
pub struct SuiteLease {
    /// The shared pair.
    infra: Arc<SharedInfra>,
}

impl SuiteLease {
    /// Acquires the shared pair, booting it on the first acquisition (or
    /// after the previous pair's teardown).
    pub async fn acquire(docker: &bollard::Docker) -> TestResult<Self> {
        {
            let mut slot = SHARED_INFRA.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = slot.as_mut() {
                slot.leases += 1;
                return Ok(SuiteLease {
                    infra: slot.infra.clone(),
                });
            }
        }
        let _boot = SHARED_BOOT.lock().await;
        {
            let mut slot = SHARED_INFRA.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = slot.as_mut() {
                slot.leases += 1;
                return Ok(SuiteLease {
                    infra: slot.infra.clone(),
                });
            }
        }
        let infra = Arc::new(boot_shared_infra(docker).await?);
        let mut slot = SHARED_INFRA.lock().unwrap_or_else(|p| p.into_inner());
        *slot = Some(SharedSlot {
            infra: infra.clone(),
            leases: 1,
        });
        Ok(SuiteLease { infra })
    }

    /// The admin URL of the shared Postgres.
    pub fn pg_admin_url(&self) -> String {
        self.infra.pg_admin_url()
    }

    /// The S3 endpoint of the shared SeaweedFS.
    pub fn s3_endpoint(&self) -> String {
        self.infra.s3_endpoint()
    }

    /// A bounded tail of the shared SeaweedFS container's logs, for the
    /// failure-path diagnostics: object_store surfaces only the HTTP status
    /// of a failed PUT, never the server's own reason. The shared container
    /// logs every test's requests, so the tail names what the failing test
    /// hit last.
    pub async fn s3_log_tail(&self, tail_lines: usize) -> TestResult<String> {
        use futures::StreamExt;
        let mut stream = self.infra.docker.logs(
            &self.infra.s3.name,
            Some(
                bollard::query_parameters::LogsOptionsBuilder::default()
                    .stdout(true)
                    .stderr(true)
                    .tail(&tail_lines.to_string())
                    .build(),
            ),
        );
        let mut text = String::new();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|e| format!("reading the shared SeaweedFS logs failed: {e}"))?;
            match chunk {
                bollard::container::LogOutput::StdOut { message }
                | bollard::container::LogOutput::StdErr { message }
                | bollard::container::LogOutput::StdIn { message }
                | bollard::container::LogOutput::Console { message } => {
                    text.push_str(&String::from_utf8_lossy(&message));
                }
            }
        }
        Ok(text)
    }
}

impl Drop for SuiteLease {
    fn drop(&mut self) {
        let taken = {
            let mut slot = SHARED_INFRA.lock().unwrap_or_else(|p| p.into_inner());
            let last = match slot.as_mut() {
                Some(current) if Arc::ptr_eq(&current.infra, &self.infra) => {
                    current.leases -= 1;
                    current.leases == 0
                }
                _ => false,
            };
            if last { slot.take() } else { None }
        };
        // the last release drops the registered Arc outside the mutex; the
        // SharedInfra Drop on this thread removes the two containers
        drop(taken);
    }
}

/// Polls the shared Postgres until it answers SELECT 1 (the container
/// answers before it serves).
async fn wait_pg_ready(admin_url: &str) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match sqlx::PgPool::connect(admin_url).await {
            Ok(pool) => {
                if sqlx::query("SELECT 1").execute(&pool).await.is_ok() {
                    pool.close().await;
                    return Ok(());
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
}

/// Boots the shared pair. Postgres gets `max_connections=400` through the
/// image's command: the parallel suites hold far more than the default 100
/// (the recorded Docker-Desktop 10054 contention class). On any failure
/// everything created so far is removed before the error returns.
async fn boot_shared_infra(docker: &bollard::Docker) -> TestResult<SharedInfra> {
    // the suffix is the uuid's random tail, never its timestamp prefix: two
    // pairs booting in the same millisecond must not collide on the name
    let suffix = Uuid::now_v7().simple().to_string();
    let run = format!("{}-{}", std::process::id(), &suffix[suffix.len() - 12..]);
    let pg = start_container(
        docker,
        &format!("connectors-itest-pg-{run}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec!["postgres".into(), "-c".into(), "max_connections=400".into()],
    )
    .await?;
    let s3 = match start_container(
        docker,
        &format!("workitems-factory-s3-{run}"),
        "chrislusf/seaweedfs:4.54",
        "8333/tcp",
        vec![
            // Grow ONE volume per new bucket collection, not the copy-1
            // default batch of 7 (weed/topology/volume_growth.go) — the fix
            // upstream itself ships for `weed mini` (weed/command/mini.go).
            // No server CLI flag exists; the key rides viper's WEED_ env
            // binding (weed/util/config.go, weed/server/master_server.go).
            "WEED_MASTER_VOLUME_GROWTH_COPY_1=1".to_string(),
        ],
        vec![
            "server".to_string(),
            "-dir=/data".to_string(),
            "-s3".to_string(),
            "-s3.port=8333".to_string(),
            // A pinned 32-slot budget: without an explicit -volume.max the
            // image's entrypoint injects -volume.max=0, auto-sized from the
            // host's free disk — ~850 slots on a dev machine but a handful
            // on a CI runner, where the suite's per-test buckets exhaust it
            // ("No writable volumes and no free volumes left"). 32 covers
            // the largest suite (factory, 16 buckets) plus the 10-bucket
            // probe with headroom. Never preallocate the 1 GiB volumes.
            "-volume.max=32".to_string(),
            "-master.volumePreallocate=false".to_string(),
        ],
    )
    .await
    {
        Ok(s3) => s3,
        Err(error) => {
            remove_container_by_name(docker, &pg.name).await;
            return Err(error);
        }
    };
    let infra = SharedInfra {
        pg,
        s3,
        docker: docker.clone(),
    };
    if let Err(error) = wait_pg_ready(&infra.pg_admin_url()).await {
        remove_container_by_name(docker, &infra.pg.name).await;
        remove_container_by_name(docker, &infra.s3.name).await;
        return Err(error);
    }
    Ok(infra)
}

/// Leases the shared Postgres/SeaweedFS, boots the per-test NATS and
/// creates the test's seven tagged databases on the shared Postgres.
/// `started` receives the NATS container only — the shared pair rides the
/// returned lease, released when the last test of the process lets go.
pub async fn boot_datastores(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
    tag: &str,
) -> TestResult<(Datastores, SuiteLease)> {
    validate_tag(tag)?;
    let suffix = Uuid::now_v7().simple().to_string();
    let run = format!("{}-{}", std::process::id(), &suffix[suffix.len() - 12..]);
    let lease = SuiteLease::acquire(docker).await?;
    let nats = start_container(
        docker,
        &format!("connectors-itest-nats-{run}"),
        "nats:2-alpine",
        "4222/tcp",
        vec![],
        vec!["-js".into()],
    )
    .await?;
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);
    started.push(nats);

    let admin_pool = sqlx::PgPool::connect(&lease.pg_admin_url()).await?;
    for db in [
        "iam",
        "launcher",
        "harness",
        "sandbox",
        "connectors",
        "workflows",
        "workitems",
    ] {
        // AssertSqlSafe: the tag is validated lowercase-alphanumeric above
        // (the bridge suite's pattern), the identifier is quoted regardless
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{db}_{tag}\""
        )))
        .execute(&admin_pool)
        .await?;
    }
    admin_pool.close().await;
    let base = lease
        .pg_admin_url()
        .trim_end_matches("/postgres")
        .to_string();
    Ok((
        Datastores {
            iam_db_url: format!("{base}/iam_{tag}"),
            launcher_db_url: format!("{base}/launcher_{tag}"),
            harness_db_url: format!("{base}/harness_{tag}"),
            sandbox_db_url: format!("{base}/sandbox_{tag}"),
            connectors_db_url: format!("{base}/connectors_{tag}"),
            workflows_db_url: format!("{base}/workflows_{tag}"),
            workitems_db_url: format!("{base}/workitems_{tag}"),
            nats_url,
        },
        lease,
    ))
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

/// Boots iam and its database. `token_ttl_seconds` is the minted tokens'
/// lifetime: 900 for the scripted suites, longer for the live smoke whose
/// real-model run outlives a quarter hour (the services hold their tokens
/// statically).
pub async fn boot_iam(datastores: &Datastores, token_ttl_seconds: u64) -> TestResult<IamParts> {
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
    config.token.ttl_seconds = token_ttl_seconds;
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
    let iam_router = aioverload_iam_server::router(state.clone(), false)?;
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
            Vec::new(),
        )
        .attributes(Some(Arc::new(orchestrator.clone()))),
    );
    let app_state = Arc::new(aioverload_sandbox::http::AppState::new(
        orchestrator.clone(),
        events.clone(),
        idem_store.clone(),
    ));
    let served = serve_router(aioverload_sandbox::http::router(
        app_state,
        guard_state,
        false,
    ))
    .await?;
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

/// The model endpoint the integrated scenario points the harness at — the
/// fake OpenAI-compatible one of the simulated suites, or the real one of
/// the live smoke.
pub struct IntegratedModel {
    /// The OpenAI-compatible endpoint's base URL.
    pub base_url: String,
    /// The model profile id configured into the harness's model registry.
    pub profile_id: String,
    /// The model name the session names.
    pub model: String,
}

/// The fake model's catalog profile. rig's openai dialect demands a
/// credential read from the environment; this test binary runs a single
/// scenario, so the set is safe.
pub fn fake_model_profile(model: &IntegratedModel) -> aioverload_harness::providers::ModelProfile {
    unsafe { std::env::set_var(MODEL_KEY_ENV, "integrated-test-key") };
    aioverload_harness::providers::ModelProfile {
        id: model.profile_id.clone(),
        description: "the integrated test's local OpenAI-compatible fake".to_string(),
        reference_prefix: "openai".to_string(),
        api_key_env: Some(MODEL_KEY_ENV.to_string()),
        base_url: Some(model.base_url.clone()),
        base_url_required: true,
    }
}

/// Boots the REAL harness daemon in process behind its FF1 guard, with the
/// given catalog profile (the fake's, or the live smoke's real endpoint —
/// the profile's `api_key_env` names the credential the harness reads at
/// connect time) and the given turn limits (the scripted suites need only a
/// couple of round-trips; a real model gets headroom).
pub async fn boot_real_harness(
    iam: &IamParts,
    datastores: &Datastores,
    sandbox_base: &str,
    profile: &aioverload_harness::providers::ModelProfile,
    turn_limits: aioverload_harness::agent_loop::TurnLimits,
) -> TestResult<(
    ServedRouter,
    aioverload_harness::session::SessionStore,
    tokio::task::JoinHandle<()>,
)> {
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
        aioverload_harness::EventsQuotaConfig::default(),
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

    let models = Arc::new(aioverload_harness::providers::ModelRegistry::new(
        aioverload_harness::providers::ModelCatalog::load_committed()?
            .with_extras(vec![profile.clone()])?,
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
            Vec::new(),
        )
        .attributes(Some(Arc::new(
            aioverload_launcher::guard::RunAttributeResolver::new(launcher_store.clone()),
        ))),
    ))
}

/// Builds the launcher daemon over its configuration and serves the guarded
/// router plus the NATS command face. `artifacts_prefix` is the object-store
/// key prefix of the artifact sink — the factory vertical passes `launcher`
/// so the connector's change-set prefix rule (`<prefix>/runs/`) matches.
pub async fn boot_launcher(
    launcher_config: aioverload_launcher::config::LauncherConfig,
    launcher_store: aioverload_launcher::state::Store,
    iam_base: &str,
    signing_public: &str,
    datastores: &Datastores,
    object_store: Arc<dyn aioverload_shared::object_store::ObjectStore>,
    artifacts_prefix: &str,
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
            artifacts_prefix,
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
    let commands: Arc<dyn aioverload_launcher::launch::RunCommandPort> = Arc::new(launcher.clone());
    let app_state = Arc::new(aioverload_launcher::http::AppState::new(launcher, commands));
    let router = aioverload_launcher::http::router(app_state, guard_state, false);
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
/// streamed SSE, answering every call with the proposal text.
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

/// The Responses-API SSE answer: the proposal text, every call.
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
    /// The started containers — the per-test NATS only; the shared
    /// Postgres/SeaweedFS pair rides the lease.
    pub containers: Vec<Container>,
    /// The suite lease on the shared Postgres/SeaweedFS. A field, so it
    /// releases only after the Drop body: the run-environment cleanup reads
    /// this stack's launcher database on the shared Postgres.
    pub lease: SuiteLease,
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
        // per-test NATS are removed here, while the shared pair stays up for
        // the other tests (the lease field releases after this body, so the
        // launcher-database read below still sees a live Postgres). Drop
        // cannot await, so a dedicated thread runs its own runtime and this
        // thread joins it.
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

/// Boots the whole REAL stack for A12. `tag` uniquely names the test's
/// seven databases on the process-shared Postgres.
pub async fn boot_integrated_stack(
    docker: &bollard::Docker,
    model: &IntegratedModel,
    tag: &str,
) -> TestResult<IntegratedStack> {
    let mut started = Vec::new();
    let (datastores, lease) = boot_datastores(docker, &mut started, tag).await?;
    let iam = boot_iam(&datastores, 900).await?;
    let (sandbox, sandbox_command_task) = boot_real_sandbox(&iam, &datastores).await?;
    let profile = fake_model_profile(model);
    let (harness, _harness_store, harness_command_task) = boot_real_harness(
        &iam,
        &datastores,
        &sandbox.base,
        &profile,
        aioverload_harness::agent_loop::TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 8_000,
        },
    )
    .await?;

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
        "test",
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
        lease,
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

// ---------------------------------------------------------------------------
// The factory vertical (ADR-0026 §9): the whole Story → PR loop on the real
// stack — the REAL github-connector binary and the simulated GitHub join the
// integrated stack, the object store is a real SeaweedFS container shared by
// the launcher and the connector (the hand-off buffer of ADR-0026 §3), and
// the fake model scripts the implementer's tool calls. Only the model
// endpoint and the vendor API are doubled.
// ---------------------------------------------------------------------------

use super::github_sim;

/// The webhook secret of the factory stack (the sim's deliveries).
pub const FACTORY_WEBHOOK_SECRET: &str = "It's a Secret to Everybody";
/// The configured GitHub App installation id of the factory stack.
pub const FACTORY_INSTALLATION: u64 = 42;
/// The catalog key of the test repository (the Story's `target_repo`).
pub const FACTORY_CATALOG_KEY: &str = "platform";
/// The repository the catalog entry resolves to on the sim.
pub const FACTORY_REPOSITORY: &str = "octo/platform";
/// The S3 secret of the factory stack (hunted by the hygiene proof).
pub const FACTORY_S3_SECRET: &str = "test-s3-secret";
/// The analysis proposal the fake model answers to every refinement call.
pub const FACTORY_PROPOSAL: &str =
    "add the retry loop around the flaky call and cover it with a timing test";

/// One scripted tool call of the implement turn.
#[derive(Debug, Clone)]
pub struct ImplementCall {
    /// The tool name (`exec`, `read_file`, `write_file`).
    pub name: String,
    /// The tool arguments.
    pub arguments: Value,
}

/// One scripted implement turn: the tool calls in order, then the final
/// assistant text. The fake model answers the turn's first call with
/// `calls[0]`, the call after k tool results with `calls[k]`, and the call
/// after the last result with `text` — deterministic, one script per
/// implementation run, consumed in order.
#[derive(Debug, Clone)]
pub struct ImplementScript {
    /// The tool calls, in order.
    pub calls: Vec<ImplementCall>,
    /// The final assistant text.
    pub text: String,
}

impl ImplementScript {
    /// One exec call running `script` under `sh -c`, then `text`.
    pub fn exec(script: &str, text: &str) -> Self {
        ImplementScript {
            calls: vec![ImplementCall {
                name: "exec".to_string(),
                arguments: json!({ "cmd": ["sh", "-c", script] }),
            }],
            text: text.to_string(),
        }
    }

    /// The implement turn of a change-set: one exec that first reports the
    /// seeded workspace root and the pristine `.aioverload/base` copy (the
    /// seed proof — the tool result rides into the recorded requests), then
    /// writes the files and the change-set manifest.
    pub fn change_set(files: &[(&str, &str)], deletions: &[&str]) -> Self {
        let mut script = String::from(
            "set -e\necho '=== seeded workspace ==='\ncat src/main.rs\necho '=== pristine base ==='\ncat .aioverload/base/src/main.rs\nmkdir -p .aioverload\n",
        );
        for (path, content) in files {
            if let Some((parent, _)) = path.rsplit_once('/') {
                script.push_str(&format!("mkdir -p '{parent}'\n"));
            }
            script.push_str(&format!(
                "cat > '{path}' <<'AIO_FACTORY_EOF'\n{content}AIO_FACTORY_EOF\n"
            ));
        }
        let manifest = json!({
            "changed": files.iter().map(|(path, _)| path).collect::<Vec<_>>(),
            "deleted": deletions,
        });
        script.push_str(&format!(
            "cat > .aioverload/changes.json <<'AIO_FACTORY_EOF'\n{}\nAIO_FACTORY_EOF\n",
            serde_json::to_string(&manifest).expect("the manifest serializes")
        ));
        ImplementScript::exec(&script, "the implementation is complete")
    }
}

/// The fake model's shared state for the factory vertical.
pub struct FactoryModelState {
    /// The model name.
    pub model: String,
    /// The call counter.
    pub calls: std::sync::atomic::AtomicUsize,
    /// The recorded request bodies.
    pub requests: std::sync::Mutex<Vec<Value>>,
    /// The opt-in response gate (the panic/cancel proofs hold a run open).
    gate: tokio::sync::watch::Sender<bool>,
    /// The analysis answer (every tool-less call).
    proposal: String,
    /// The queued implement turns, consumed in order.
    scripts: std::sync::Mutex<std::collections::VecDeque<ImplementScript>>,
    /// The active implement turn.
    current: std::sync::Mutex<Option<ImplementScript>>,
}

/// The fake model of the factory vertical: the analysis calls (no tools)
/// get the proposal text; the implement calls (the story-implementer
/// profile's tools ride the request) drive the queued [`ImplementScript`]s.
pub struct FactoryModel {
    /// The base URL.
    pub base: String,
    /// The serve task.
    pub task: tokio::task::JoinHandle<()>,
    /// The shared state.
    pub state: Arc<FactoryModelState>,
}

impl FactoryModel {
    /// Boots the endpoint on an ephemeral port.
    pub async fn start(model: &str, proposal: &str) -> TestResult<Self> {
        let (gate, _rx) = tokio::sync::watch::channel(false);
        let state = Arc::new(FactoryModelState {
            model: model.to_string(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            requests: std::sync::Mutex::new(Vec::new()),
            gate,
            proposal: proposal.to_string(),
            scripts: std::sync::Mutex::new(std::collections::VecDeque::new()),
            current: std::sync::Mutex::new(None),
        });
        let route_state = state.clone();
        let app = axum::Router::new().route(
            "/responses",
            axum::routing::post(move |body: String| {
                let state = route_state.clone();
                async move { factory_sse_response(&state, &body).await }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(FactoryModel {
            base: format!("http://{addr}"),
            task,
            state,
        })
    }

    /// The bodies of every model request, in order.
    pub fn requests(&self) -> Vec<Value> {
        self.state.requests.lock().expect("the requests").clone()
    }

    /// Arms the response gate: every subsequent model call is recorded but
    /// its response is HELD — the run depending on it stays open.
    pub fn arm(&self) {
        self.state.gate.send_replace(true);
    }

    /// Releases the gate.
    pub fn release(&self) {
        self.state.gate.send_replace(false);
    }

    /// Queues one implement turn.
    pub fn push_script(&self, script: ImplementScript) {
        self.state
            .scripts
            .lock()
            .expect("the scripts")
            .push_back(script);
    }
}

/// The assistant message item of the Responses API.
fn factory_message(text: &str) -> Value {
    json!({
        "type": "message",
        "id": "msg_factory_1",
        "role": "assistant",
        "status": "completed",
        "content": [{ "type": "output_text", "text": text, "annotations": [] }],
    })
}

/// The Responses-API SSE answer of the factory model.
async fn factory_sse_response(state: &FactoryModelState, body: &str) -> axum::response::Response {
    let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    state
        .requests
        .lock()
        .expect("the requests")
        .push(request.clone());
    state
        .calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // the opt-in gate: while armed, the response is held (the request and
    // the counter above are recorded unchanged)
    let mut gate = state.gate.subscribe();
    while *gate.borrow() {
        if gate.changed().await.is_err() {
            break;
        }
    }
    let has_tools = request["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty());
    let item = if !has_tools {
        factory_message(&state.proposal)
    } else {
        let rounds = request["input"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter(|item| item["type"] == "function_call_output")
                    .count()
            })
            .unwrap_or(0);
        if rounds == 0 {
            let script = state
                .scripts
                .lock()
                .expect("the scripts")
                .pop_front()
                .expect("an implement script is queued for every implement run");
            let first = script.calls.first().cloned();
            *state.current.lock().expect("the current script") = Some(script);
            match first {
                Some(call) => json!({
                    "type": "function_call",
                    "id": "fc_factory_0",
                    "call_id": "call-factory-0",
                    "name": call.name,
                    "arguments": call.arguments.to_string(),
                }),
                None => {
                    let text = state
                        .current
                        .lock()
                        .expect("the current script")
                        .as_ref()
                        .expect("the script was just stored")
                        .text
                        .clone();
                    factory_message(&text)
                }
            }
        } else {
            let current = state.current.lock().expect("the current script");
            let script = current.as_ref().expect("an implement turn is active");
            if rounds < script.calls.len() {
                json!({
                    "type": "function_call",
                    "id": format!("fc_factory_{rounds}"),
                    "call_id": format!("call-factory-{rounds}"),
                    "name": script.calls[rounds].name,
                    "arguments": script.calls[rounds].arguments.to_string(),
                })
            } else {
                factory_message(&script.text)
            }
        }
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
            "id": "resp_factory",
            "object": "response",
            "created_at": 1_700_000_000,
            "status": "completed",
            "model": state.model,
            "output": [item],
            "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
        },
    })
    .to_string();
    sse_frames(vec![item_done, terminal])
}

/// The shared object store of the factory stack: the process-shared
/// SeaweedFS (the platform's default backend, leased with the datastores)
/// with THIS test's own bucket created, plus the client the launcher and
/// the assertions use.
pub struct FactoryObjects {
    /// The S3 endpoint (`http://127.0.0.1:<port>`).
    pub endpoint: String,
    /// The bucket.
    pub bucket: String,
    /// The client.
    pub client: Arc<dyn aioverload_shared::object_store::ObjectStore>,
}

/// Creates the test's bucket on the shared SeaweedFS. The bucket dies with
/// the shared container at the last lease release — nothing is deleted per
/// test, so no delete ever races a live pool.
pub async fn boot_factory_objects(lease: &SuiteLease, tag: &str) -> TestResult<FactoryObjects> {
    validate_tag(tag)?;
    let endpoint = lease.s3_endpoint();
    let bucket = format!("artifacts-{tag}");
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
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let config = aioverload_shared::objects::ObjectStorageConfig {
        endpoint: Some(endpoint.clone()),
        bucket: bucket.clone(),
        region: None,
        access_key_id: "test-key-id".to_string(),
        secret_access_key: FACTORY_S3_SECRET.to_string(),
        allow_http: true,
        sse_kms_key_id: None,
    };
    let client: Arc<dyn aioverload_shared::object_store::ObjectStore> = Arc::new(config.client()?);
    Ok(FactoryObjects {
        endpoint,
        bucket,
        client,
    })
}

/// Locates the github-connector binary. The FIRST call of each cargo-test
/// process always runs a real, freshness-checked cargo build — the workitems
/// test build does not produce the standalone binary, and a file on disk is
/// not a freshness check: a stale pre-fix binary once spawned against the
/// live GitHub because only the library had been rebuilt. Later spawns of
/// the same process reuse the cached success, so parallel tests never
/// stampede cargo and a failed build stays retryable by the next spawn; the
/// committed sqlx cache keeps the build offline-capable.
/// shortcut: the build relinks when the standalone bin's dependency
/// fingerprint differs from the test graph's (~60–70 s measured on this
/// Windows host); `--features aioverload-shared/http` aligns it with the
/// workitems test graph (the launcher/harness dev-dependencies pull
/// shared/http), but a shared feature added to that graph later reintroduces
/// the mismatch — slow, never stale. A dedicated CARGO_TARGET_DIR stays
/// rejected unless profiling justifies the extra disk.
fn connector_binary() -> TestResult<std::path::PathBuf> {
    static BINARY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(path) = BINARY.get() {
        return Ok(path.clone());
    }
    let _guard = BUILD.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = BINARY.get() {
        return Ok(path.clone());
    }
    let path = build_connector_binary()?;
    let _ = BINARY.set(path.clone());
    Ok(path)
}

/// The one freshness-checked build behind [`connector_binary`]'s cache.
fn build_connector_binary() -> TestResult<std::path::PathBuf> {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let name = if cfg!(windows) {
        "github-connector.exe"
    } else {
        "github-connector"
    };
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| root.join("target"));
    let path = target.join("debug").join(name);
    let status = std::process::Command::new(env!("CARGO"))
        .args([
            "build",
            "-p",
            "aioverload-connectors",
            "--bin",
            "github-connector",
            "--features",
            "aioverload-shared/http",
        ])
        .env("SQLX_OFFLINE", "true")
        .current_dir(&root)
        .status()?;
    if !status.success() {
        return Err(format!("building the github-connector binary failed: {status}").into());
    }
    if !path.exists() {
        return Err(format!(
            "the github-connector binary is missing at {}",
            path.display()
        )
        .into());
    }
    Ok(path)
}

/// The GitHub App coordinates the factory connector boots with — the
/// simulated App of the acceptance, or the real App of the live smoke
/// (ADR-0026 §9). The private key and the webhook secret are secrets: they
/// ride the child process env, never a log.
pub struct ConnectorGithubConfig {
    /// The App id (the `iss` of the App JWT).
    pub app_id: String,
    /// The App installation covering the test repository.
    pub installation: u64,
    /// The vendor API base — the sim, or `https://api.github.com`.
    pub api_base: String,
    /// The App's RS256 private key (PEM). A secret.
    pub private_key: String,
    /// The webhook secret (the factory actions never use webhooks; the
    /// connector config requires one). A secret.
    pub webhook_secret: String,
    /// The catalog key the stories target (`target_repo`).
    pub catalog_key: String,
    /// The `owner/repo` the catalog key resolves to.
    pub owner_repo: String,
    /// The branch the snapshot pins and the pull request targets.
    pub base_branch: String,
    /// The ADR-0035 §6 import opt-in of the catalog entry (the import
    /// ingress suite sets it; the factory verticals never do).
    pub import_issues: bool,
}

impl ConnectorGithubConfig {
    /// The simulated GitHub App of the acceptance suite, pointed at the
    /// spawned sim.
    fn simulated(sim_base: &str) -> Self {
        ConnectorGithubConfig {
            app_id: github_sim::SIM_APP_ID.to_string(),
            installation: FACTORY_INSTALLATION,
            api_base: sim_base.to_string(),
            private_key: github_sim::SIM_APP_KEY_PEM.to_string(),
            webhook_secret: FACTORY_WEBHOOK_SECRET.to_string(),
            catalog_key: FACTORY_CATALOG_KEY.to_string(),
            owner_repo: FACTORY_REPOSITORY.to_string(),
            base_branch: "main".to_string(),
            import_issues: false,
        }
    }
}

/// The github-connector process of the factory stack (kill -9 semantics,
/// mirroring the connectors suite's ConnectorProc).
pub struct FactoryConnector {
    /// The child.
    child: tokio::process::Child,
    /// The base URL of its HTTP ingress.
    pub base: String,
    /// The stderr buffer, for diagnostics and the secret scan.
    stderr: Arc<std::sync::Mutex<String>>,
}

impl FactoryConnector {
    /// Spawns the connector against the factory stack and waits for its
    /// health probe: the configured vendor API (the sim or the real
    /// GitHub), the configured catalog entry, the shared SeaweedFS as the
    /// object store when one is provided (the import ingress suite boots
    /// none — the snapshot/publish hand-off is irrelevant to it).
    pub async fn spawn(
        datastores: &Datastores,
        iam_base: &str,
        signing_public: &str,
        github: &ConnectorGithubConfig,
        service_token: &str,
        objects: Option<&FactoryObjects>,
    ) -> TestResult<Self> {
        let binary = connector_binary()?;
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = probe.local_addr()?.port();
        drop(probe);
        let bind = format!("127.0.0.1:{port}");
        let catalog_prefix = format!(
            "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__{}",
            github.catalog_key.to_ascii_uppercase()
        );
        let mut command = tokio::process::Command::new(binary);
        command
            .arg("--log-level")
            .arg("debug")
            .env("GITHUB_CONNECTOR_DB__URL", &datastores.connectors_db_url)
            .env("GITHUB_CONNECTOR_EVENTS__NATS_URL", &datastores.nats_url)
            .env("GITHUB_CONNECTOR_GUARD__IAM_URL", iam_base)
            .env("GITHUB_CONNECTOR_GUARD__TOKEN_PUBLIC_KEY", signing_public)
            .env("GITHUB_CONNECTOR_IAM__SERVICE_TOKEN", service_token)
            .env("GITHUB_CONNECTOR_GITHUB__APP_ID", &github.app_id)
            .env(
                "GITHUB_CONNECTOR_GITHUB__INSTALLATIONS",
                github.installation.to_string(),
            )
            .env("GITHUB_CONNECTOR_GITHUB__API_BASE", &github.api_base)
            .env("GITHUB_CONNECTOR_GITHUB__PRIVATE_KEY", &github.private_key)
            .env(
                "GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET",
                &github.webhook_secret,
            )
            .env(format!("{catalog_prefix}__OWNER_REPO"), &github.owner_repo)
            .env(
                format!("{catalog_prefix}__INSTALLATION"),
                github.installation.to_string(),
            )
            .env(
                format!("{catalog_prefix}__BASE_BRANCH"),
                &github.base_branch,
            )
            .env(
                format!("{catalog_prefix}__IMPORT_ISSUES"),
                github.import_issues.to_string(),
            )
            .env("GITHUB_CONNECTOR_JOURNAL__LEASE_MS", "45000")
            .env("GITHUB_CONNECTOR_HTTP__BIND", &bind)
            .env("RUST_LOG", "info")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(objects) = objects {
            command
                .env("GITHUB_CONNECTOR_OBJECTS__S3__ENDPOINT", &objects.endpoint)
                .env("GITHUB_CONNECTOR_OBJECTS__S3__BUCKET", &objects.bucket)
                .env("GITHUB_CONNECTOR_OBJECTS__S3__ACCESS_KEY_ID", "test-key-id")
                .env(
                    "GITHUB_CONNECTOR_OBJECTS__S3__SECRET_ACCESS_KEY",
                    FACTORY_S3_SECRET,
                )
                .env("GITHUB_CONNECTOR_OBJECTS__S3__ALLOW_HTTP", "true");
        }
        let mut child = command.spawn()?;
        let stderr_pipe = child.stderr.take().expect("stderr is piped");
        let stdout_pipe = child.stdout.take().expect("stdout is piped");
        let stderr = Arc::new(std::sync::Mutex::new(String::new()));
        for pipe in [
            Box::new(stderr_pipe) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
            Box::new(stdout_pipe),
        ] {
            let stderr_buf = stderr.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(pipe).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut buf = stderr_buf.lock().unwrap_or_else(|p| p.into_inner());
                    buf.push_str(&line);
                    buf.push('\n');
                }
            });
        }
        let connector = FactoryConnector {
            child,
            base: format!("http://{bind}"),
            stderr,
        };
        connector.wait_healthy().await.map_err(|e| {
            let logs = connector
                .stderr
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            format!("{e}; the connector logs:\n{logs}")
        })?;
        Ok(connector)
    }

    /// Polls the webhook verification door until the connector's HTTP face
    /// answers (a 401 missing-HMAC refusal proves the server is serving).
    /// One client for every probe — a fresh client per attempt measurably
    /// multiplied the wait.
    async fn wait_healthy(&self) -> TestResult<()> {
        let http = reqwest::Client::new();
        let mut attempt = 0;
        loop {
            attempt += 1;
            if let Ok(response) = http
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
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The captured stderr, for diagnostics and the secret scan.
    pub fn logs(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl Drop for FactoryConnector {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// Rebuilds the launcher's NATS command face over the same store and
/// configuration (the F10 barrier: the face is aborted before the
/// implementation starts, so the agent step's run create pends in the
/// stream until the respawn consumes it — never a race against the seed).
pub async fn respawn_launcher_command_face(
    launcher_config: &aioverload_launcher::config::LauncherConfig,
    launcher_store: &aioverload_launcher::state::Store,
    iam_base: &str,
    signing_public: &str,
    datastores: &Datastores,
    object_store: Arc<dyn aioverload_shared::object_store::ObjectStore>,
    artifacts_prefix: &str,
) -> TestResult<tokio::task::JoinHandle<()>> {
    let registry =
        aioverload_launcher::config::HarnessRegistry::assemble(&launcher_config.catalog)?;
    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let read_timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let iam_client =
        aioverload_launcher::IamClient::new(iam_base, read_timeouts.0, read_timeouts.1)?;
    let launcher = aioverload_launcher::launch::Launcher::new(
        launcher_store.clone(),
        iam_client,
        registry,
        Arc::new(launcher_config.clone()),
        aioverload_launcher::launch::LauncherEvents::connected(bus.clone()),
        Some(aioverload_launcher::artifacts::Artifacts::new(
            object_store,
            artifacts_prefix,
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
        launcher_store.clone(),
        aioverload_launcher::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ),
        aioverload_launcher::guard::SERVICE,
    ));
    let handler = Arc::new(aioverload_launcher::commands::CommandHandler::new(
        launcher,
        launcher_config.sandbox.service_token.clone(),
        aioverload_launcher::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        ),
    ));
    let command_task = aioverload_launcher::commands::serve_durable(
        command_guard,
        handler,
        bus,
        &launcher_config.commands.stream,
        &launcher_config.commands.durable,
    )
    .await?;
    Ok(command_task)
}

/// The whole REAL factory stack: the integrated stack (the leased shared
/// Postgres/SeaweedFS, the per-test NATS, iam, sandbox, harness, launcher),
/// the real github-connector binary, the simulated GitHub and the test's
/// bucket on the shared object store.
pub struct FactoryStack {
    /// The integrated stack (its Drop guard cleans the environments and the
    /// per-test NATS, then releases the lease on the shared pair).
    pub stack: IntegratedStack,
    /// The github-connector process.
    pub connector: FactoryConnector,
    /// The simulated GitHub.
    pub sim: github_sim::GithubSim,
    /// The shared object store.
    pub objects: FactoryObjects,
    /// The launcher's NATS command face (abortable — the F10 barrier).
    pub launcher_command: tokio::task::JoinHandle<()>,
    /// The launcher configuration (the command-face respawn).
    pub launcher_config: aioverload_launcher::config::LauncherConfig,
    /// The datastore coordinates (the command-face respawn).
    pub datastores: Datastores,
}

impl FactoryStack {
    /// The launcher's artifacts prefix — the connector's change-set prefix
    /// rule reads `<prefix>/runs/`.
    pub const ARTIFACTS_PREFIX: &'static str = "launcher";

    /// Aborts the launcher's NATS command face: a run create published
    /// afterwards pends in the stream until [`Self::resume_launcher_commands`].
    pub fn pause_launcher_commands(&self) {
        self.launcher_command.abort();
    }

    /// Respawns the launcher's NATS command face: the pended creates are
    /// consumed from the durable.
    pub async fn resume_launcher_commands(&mut self) -> TestResult<()> {
        self.launcher_command = respawn_launcher_command_face(
            &self.launcher_config,
            &self.stack.launcher_store,
            &self.stack.iam_base,
            &self.stack.signing_public,
            &self.datastores,
            self.objects.client.clone(),
            Self::ARTIFACTS_PREFIX,
        )
        .await?;
        Ok(())
    }

    /// Tears the stack down (the Drop guards do the work), then asserts
    /// every run environment it created is gone from the engine.
    pub async fn teardown_asserting_no_envs(self) -> TestResult<()> {
        let envs = self.stack.run_env_names().await?;
        let docker = self.stack.docker.clone();
        drop(self);
        assert_envs_gone(&docker, &envs).await;
        Ok(())
    }
}

impl Drop for FactoryStack {
    fn drop(&mut self) {
        // the command face stops first; the connector process and the sim
        // drop with the struct (the connector's Drop kills the child); the
        // integrated stack's Drop guard cleans the environments and the
        // per-test NATS, then releases the lease on the shared pair
        self.launcher_command.abort();
    }
}

// ---------------------------------------------------------------------------
// The live smoke (ADR-0026 §9, the connectors README runbook): the same real
// stack, but the connector drives the REAL GitHub API and the harness a REAL
// OpenAI-compatible model endpoint. Every coordinate arrives from the process
// environment — nothing is committed, and no secret is ever printed.
// ---------------------------------------------------------------------------

/// The one repository the live smoke may touch — the runbook's dedicated
/// private test repository. The guard refuses anything else before any boot.
pub const LIVE_REPOSITORY: &str = "AIOverload-io/factory-smoke";
/// The catalog key the live stories target (`target_repo`).
pub const LIVE_CATALOG_KEY: &str = "smoke";
/// The harness model profile id of the live smoke.
pub const LIVE_MODEL_PROFILE: &str = "factory-live";

/// The hard guard of the live smoke: the target repository must be EXACTLY
/// the allowlisted smoke repository — no other owner, no other name, no
/// case or whitespace variation.
pub fn require_live_repository(owner_repo: &str) -> TestResult<()> {
    if owner_repo != LIVE_REPOSITORY {
        return Err(format!(
            "the live factory smoke runs only against `{LIVE_REPOSITORY}`; refusing `{owner_repo}`"
        )
        .into());
    }
    Ok(())
}

/// Reads one required live env var, naming it (never its value) on failure.
fn live_env(name: &str) -> TestResult<String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(format!("the live smoke needs `{name}` set in the environment").into()),
    }
}

/// The live smoke's external coordinates, read from the process environment:
/// the real GitHub App and the real model endpoint. The secret fields are
/// read, never printed (this type deliberately has no `Debug`).
pub struct LiveFactoryEnv {
    /// The GitHub App id (`AIOVERLOAD_LIVE_GITHUB_APP_ID`).
    pub app_id: String,
    /// The App installation covering the smoke repository
    /// (`AIOVERLOAD_LIVE_GITHUB_INSTALLATION_ID`).
    pub installation: u64,
    /// The App's private key PEM, read at runtime from the file
    /// `AIOVERLOAD_LIVE_GITHUB_PRIVATE_KEY_PATH` names. A secret.
    pub private_key_pem: String,
    /// The webhook secret (`AIOVERLOAD_LIVE_GITHUB_WEBHOOK_SECRET`) — the
    /// connector config requires one; the factory actions never use it. A
    /// secret.
    pub webhook_secret: String,
    /// The OpenAI-compatible base URL of the real model
    /// (`AIOVERLOAD_LIVE_MODEL_BASE_URL`).
    pub model_base_url: String,
    /// The real model name (`AIOVERLOAD_LIVE_MODEL`).
    pub model: String,
}

impl LiveFactoryEnv {
    /// Reads and validates the live coordinates. The repository guard runs
    /// FIRST — nothing is read or booted for any other target. The Kimi
    /// credential is only proven present: the harness reads `KIMI_API_KEY`
    /// from the process environment at connect time; the value is never
    /// stored here and never printed.
    pub fn from_env() -> TestResult<Self> {
        require_live_repository(LIVE_REPOSITORY)?;
        let app_id = live_env("AIOVERLOAD_LIVE_GITHUB_APP_ID")?;
        let installation: u64 = live_env("AIOVERLOAD_LIVE_GITHUB_INSTALLATION_ID")?
            .parse()
            .map_err(|_| "AIOVERLOAD_LIVE_GITHUB_INSTALLATION_ID is not a number")?;
        let key_path = live_env("AIOVERLOAD_LIVE_GITHUB_PRIVATE_KEY_PATH")?;
        let private_key_pem = std::fs::read_to_string(&key_path).map_err(|e| {
            format!("the App private key named by AIOVERLOAD_LIVE_GITHUB_PRIVATE_KEY_PATH cannot be read: {e}")
        })?;
        if !private_key_pem.contains("PRIVATE KEY") {
            return Err("the App private key file is not a PEM".into());
        }
        let webhook_secret = live_env("AIOVERLOAD_LIVE_GITHUB_WEBHOOK_SECRET")?;
        if webhook_secret.len() < 8 {
            return Err(
                "AIOVERLOAD_LIVE_GITHUB_WEBHOOK_SECRET is too short to be scanned for safely (8+ characters)"
                    .into(),
            );
        }
        let model_base_url = live_env("AIOVERLOAD_LIVE_MODEL_BASE_URL")?;
        let model = live_env("AIOVERLOAD_LIVE_MODEL")?;
        match std::env::var("KIMI_API_KEY") {
            Ok(value) if !value.trim().is_empty() => {}
            _ => {
                return Err(
                    "KIMI_API_KEY must be set to the real model credential (it is never printed)"
                        .into(),
                );
            }
        }
        Ok(LiveFactoryEnv {
            app_id,
            installation,
            private_key_pem,
            webhook_secret,
            model_base_url,
            model,
        })
    }

    /// The harness catalog profile of the real model: the openai dialect
    /// against the supplied endpoint, the credential read from
    /// `KIMI_API_KEY` at connect time.
    pub fn model_profile(&self) -> aioverload_harness::providers::ModelProfile {
        aioverload_harness::providers::ModelProfile {
            id: LIVE_MODEL_PROFILE.to_string(),
            description: "the live factory smoke's real OpenAI-compatible endpoint".to_string(),
            reference_prefix: "openai".to_string(),
            api_key_env: Some("KIMI_API_KEY".to_string()),
            base_url: Some(self.model_base_url.clone()),
            base_url_required: true,
        }
    }

    /// The connector's GitHub coordinates: the REAL API, the real App and
    /// the one allowlisted repository.
    pub fn github_config(&self) -> ConnectorGithubConfig {
        ConnectorGithubConfig {
            app_id: self.app_id.clone(),
            installation: self.installation,
            api_base: "https://api.github.com".to_string(),
            private_key: self.private_key_pem.clone(),
            webhook_secret: self.webhook_secret.clone(),
            catalog_key: LIVE_CATALOG_KEY.to_string(),
            owner_repo: LIVE_REPOSITORY.to_string(),
            base_branch: "main".to_string(),
            import_issues: false,
        }
    }
}

/// Boots the whole REAL factory stack against the simulated GitHub and the
/// scripted fake model (every existing factory test — unchanged behavior).
/// `tag` uniquely names the test's databases and bucket on the shared pair.
pub async fn boot_factory_stack(
    docker: &bollard::Docker,
    model: &FactoryModel,
    tag: &str,
) -> TestResult<FactoryStack> {
    let integrated_model = IntegratedModel {
        base_url: model.base.clone(),
        profile_id: "factory".to_string(),
        model: model.state.model.clone(),
    };
    let profile = fake_model_profile(&integrated_model);
    boot_factory_stack_with(docker, &integrated_model, &profile, None, tag).await
}

/// Boots the whole REAL factory stack against the LIVE GitHub API and the
/// real model endpoint (the opt-in smoke of ADR-0026 §9): the connector
/// drives the real App on the one allowlisted repository, the harness
/// connects through the real model profile, and the sim stays dormant (it
/// still fills the stack's `sim` field; nothing talks to it).
pub async fn boot_live_factory_stack(
    docker: &bollard::Docker,
    live: &LiveFactoryEnv,
    tag: &str,
) -> TestResult<FactoryStack> {
    let integrated_model = IntegratedModel {
        base_url: live.model_base_url.clone(),
        profile_id: LIVE_MODEL_PROFILE.to_string(),
        model: live.model.clone(),
    };
    boot_factory_stack_with(
        docker,
        &integrated_model,
        &live.model_profile(),
        Some(live.github_config()),
        tag,
    )
    .await
}

/// The shared factory assembly. `live` carries the real GitHub coordinates;
/// `None` spawns the simulated GitHub, registers the simulated installation
/// on it and points the connector at it.
async fn boot_factory_stack_with(
    docker: &bollard::Docker,
    model: &IntegratedModel,
    profile: &aioverload_harness::providers::ModelProfile,
    live: Option<ConnectorGithubConfig>,
    tag: &str,
) -> TestResult<FactoryStack> {
    debug_assert_eq!(
        profile.id, model.profile_id,
        "the harness profile and the launcher profiles name the same catalog entry"
    );
    let mut started = Vec::new();
    let (datastores, lease) = boot_datastores(docker, &mut started, tag).await?;
    // the live smoke's real-model run outlives the scripted suites' 900 s
    // tokens and needs more model round-trips than the scripted two
    let live_mode = live.is_some();
    let token_ttl_seconds = if live_mode { 14_400 } else { 900 };
    let turn_limits = aioverload_harness::agent_loop::TurnLimits {
        max_turn_steps: if live_mode { 12 } else { 4 },
        max_context_tokens: if live_mode { 32_000 } else { 8_000 },
    };
    let iam = boot_iam(&datastores, token_ttl_seconds).await?;
    let (sandbox, sandbox_command_task) = boot_real_sandbox(&iam, &datastores).await?;
    let (harness, _harness_store, harness_command_task) =
        boot_real_harness(&iam, &datastores, &sandbox.base, profile, turn_limits).await?;

    let launcher_pool = aioverload_launcher::state::connect(&datastores.launcher_db_url).await?;
    aioverload_launcher::state::migrate(&launcher_pool).await?;
    let launcher_store = aioverload_launcher::state::Store::new(launcher_pool.clone());
    let objects = boot_factory_objects(&lease, tag).await?;

    let mut launcher_config = test_config(
        &iam.iam_base,
        &datastores.nats_url,
        &sandbox.base,
        &harness.base,
        &iam.signing_public,
        &datastores.launcher_db_url,
    );
    launcher_config.sandbox.service_token = Some(iam.admin.token.clone());
    for name in ["ours", "story-analyst"] {
        let profile = launcher_config.profiles.get_mut(name).expect("the profile");
        profile.provider_profile = Some(model.profile_id.clone());
        profile.model = Some(model.model.clone());
    }
    // the story-implementation definition's agent step names the
    // `story-implementer` profile — the implementer's tools (ADR-0026 §2)
    let mut implementer = aioverload_launcher::config::HarnessProfile {
        provider_profile: Some(model.profile_id.clone()),
        model: Some(model.model.clone()),
        tools: vec![
            "exec".to_string(),
            "read_file".to_string(),
            "write_file".to_string(),
        ],
        ..aioverload_launcher::config::HarnessProfile::default()
    };
    implementer.manifest.toolsets = vec!["shell".to_string()];
    launcher_config
        .profiles
        .insert("story-implementer".to_string(), implementer);
    let (launcher_base, daemon, launcher_command) = boot_launcher(
        launcher_config.clone(),
        launcher_store.clone(),
        &iam.iam_base,
        &iam.signing_public,
        &datastores,
        objects.client.clone(),
        FactoryStack::ARTIFACTS_PREFIX,
    )
    .await?;

    // the GitHub face: the sim (spawned and registered) or the live API
    let sim = github_sim::GithubSim::spawn().await?;
    let github = match live {
        Some(config) => config,
        None => {
            sim.state
                .installations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(FACTORY_INSTALLATION);
            ConnectorGithubConfig::simulated(&sim.base)
        }
    };
    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    let workflows_pool = sqlx::PgPool::connect(&datastores.workflows_db_url).await?;
    let workitems_pool = sqlx::PgPool::connect(&datastores.workitems_db_url).await?;
    let stack = IntegratedStack {
        iam_base: iam.iam_base.clone(),
        admin: iam.admin,
        launcher_base,
        sandbox_base: sandbox.base,
        harness_base: harness.base,
        docker: docker.clone(),
        containers: started,
        lease,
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
            unit_task(iam.iam_server),
        ],
    };
    let connector_token = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;
    let connector = FactoryConnector::spawn(
        &datastores,
        &stack.iam_base,
        &stack.signing_public,
        &github,
        &connector_token,
        Some(&objects),
    )
    .await?;
    Ok(FactoryStack {
        stack,
        connector,
        sim,
        objects,
        launcher_command,
        launcher_config,
        datastores,
    })
}

// ---------------------------------------------------------------------------
// The factory vertical's shared drivers — extracted from factory.rs so the
// live smoke drives the identical steps against the real services.
// ---------------------------------------------------------------------------

/// Creates an epic through the HTTP face, filed under the project.
pub async fn create_epic(api: &Api, project_id: &str, title: &str) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": title, "description": "the epic", "project_id": project_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the epic create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Creates a story under an epic, in the epic's project, targeting the
/// given catalog key.
pub async fn create_story(
    api: &Api,
    project_id: &str,
    epic_id: &str,
    title: &str,
    description: &str,
    acceptance_criteria: &str,
    target_repo: &str,
) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({
                "type_name": "story",
                "parent_id": epic_id,
                "title": title,
                "description": description,
                "acceptance_criteria": acceptance_criteria,
                "target_repo": target_repo,
                "project_id": project_id,
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the story create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Polls the item detail until the status matches.
pub async fn wait_item(reporter: &Api, story_id: &str, want: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some(want) {
            return Ok(body);
        }
        if attempt > 450 {
            return Err(format!("the item never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The implement step's run id of one implementation execution.
pub fn implement_run_id(execution_id: Uuid) -> Uuid {
    aioverload_workitems::ids::step_execution_id(execution_id, "implement")
}

/// The publish step's step-execution id (the deterministic branch suffix).
pub fn publish_seid(execution_id: Uuid) -> Uuid {
    aioverload_workitems::ids::step_execution_id(execution_id, "publish")
}

/// The activity kinds of an item detail, in order.
pub fn activity_kinds(detail: &Value) -> Vec<String> {
    detail["activity"]
        .as_array()
        .expect("activity")
        .iter()
        .map(|row| row["kind"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Lists the object-store keys under one prefix.
pub async fn keys_under(factory: &FactoryStack, prefix: &str) -> TestResult<Vec<String>> {
    use futures::StreamExt;
    let mut keys = Vec::new();
    let mut list =
        factory
            .objects
            .client
            .list(Some(&aioverload_shared::object_store::path::Path::from(
                prefix,
            )));
    while let Some(entry) = list.next().await {
        keys.push(entry?.location.to_string());
    }
    Ok(keys)
}

/// Downloads one object.
pub async fn download(factory: &FactoryStack, key: &str) -> TestResult<Vec<u8>> {
    let bytes = factory
        .objects
        .client
        .get(&aioverload_shared::object_store::path::Path::from(key))
        .await?
        .bytes()
        .await?;
    Ok(bytes.to_vec())
}
