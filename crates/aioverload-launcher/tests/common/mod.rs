//! The shared boot of the launcher's integration tests: real Postgres and
//! NATS containers (through bollard — the org's precedent from the
//! sandbox's full-stack test, because testcontainers pins an older bollard
//! than the sandbox crate), the real iam server in process exactly the way
//! its own API tests boot it, and — depending on the suite — either the
//! two HTTP-boundary stubs round 1 was honest about, or the real services:
//!
//! - the **stub sandbox** (`boot_stack`): the sandbox API's contract
//!   (create, inspect, exec, copy, destroy) implemented over a local
//!   workspace directory and real local process execution — the client
//!   boundary is the real `SandboxClient` code; only the daemon behind it
//!   is a test double. The real sandbox puts the same commands inside
//!   containers.
//! - the **stub harness** (`boot_stack`): the ours-harness session API's
//!   contract, streaming the platform's run event vocabulary — the real
//!   harness daemon exists now and `boot_integrated_stack` boots it.
//! - the **real sandbox and harness** (`boot_integrated_stack`): the true
//!   routers behind their true guards — the sandbox over the container
//!   engine (real environments, real exec, real copies) and the harness
//!   with its rig provider, tool gate and rollout log — wired to the same
//!   real iam. `tests/integrated.rs` runs the whole user journey on that.
//!
//! No dev bypass exists anywhere: every request through a guarded router
//! carries a real token minted by the real iam.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use serde_json::{Value, json};
use uuid::Uuid;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The bootstrap admin's exchange password (created by [`boot_iam`]).
pub const ADMIN_PASSWORD: &str = "launcher-test-admin";
/// The plain human owner principal's name and exchange password.
pub const ALICE_NAME: &str = "alice";
pub const ALICE_PASSWORD: &str = "launcher-test-alice";
/// The second plain human's name and exchange password — the foreign
/// principal the ownership deny matrix needs.
pub const BOB_NAME: &str = "bob";
pub const BOB_PASSWORD: &str = "launcher-test-bob";

/// The stubs' error type: any failure becomes a `500` naming it.
pub struct StubError(pub String);

impl std::fmt::Debug for StubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StubError({})", self.0)
    }
}

impl From<Box<dyn std::error::Error + Send + Sync>> for StubError {
    fn from(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        StubError(error.to_string())
    }
}

impl From<std::io::Error> for StubError {
    fn from(error: std::io::Error) -> Self {
        StubError(error.to_string())
    }
}

impl From<base64::DecodeError> for StubError {
    fn from(error: base64::DecodeError) -> Self {
        StubError(error.to_string())
    }
}

impl axum::response::IntoResponse for StubError {
    fn into_response(self) -> axum::response::Response {
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "error": self.0 })),
        )
            .into_response()
    }
}

/// One started container: its name and the localhost port something is
/// published on.
pub struct Container {
    /// The container name, for cleanup.
    pub name: String,
    /// The published port, as text.
    pub port: String,
}

/// Starts one image with one published container port, bound to 127.0.0.1
/// on an ephemeral host port — the pattern proven by the sandbox's
/// full-stack test. `cmd` overrides the image's command when non-empty
/// (the NATS server needs `-js` for JetStream).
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
        labels: Some(
            [(
                aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                "false".to_string(),
            )]
            .into(),
        ),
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

/// Starts the ACL NATS for the deployment suite: the rendered server
/// config is uploaded into the scratch image before start (no shell in
/// it — the bridge lane's tar pattern), the client port published for the
/// in-process stack (which connects credential-less and is mapped to the
/// config's `no_auth_user`).
pub async fn start_acl_nats(
    docker: &bollard::Docker,
    name: &str,
    config: &str,
) -> TestResult<Container> {
    use futures::StreamExt;
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image("nats:2.12.4")
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling nats:2.12.4 failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some("nats:2.12.4".into()),
                cmd: Some(vec!["--config".into(), "/nats.conf".into(), "-js".into()]),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(
                        std::iter::once((
                            "4222/tcp".to_string(),
                            Some(vec![bollard::models::PortBinding {
                                host_ip: Some("127.0.0.1".into()),
                                host_port: None,
                            }]),
                        ))
                        .collect(),
                    ),
                    ..bollard::models::HostConfig::default()
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the ACL NATS container failed: {e}"))?;
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(config.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, "nats.conf", config.as_bytes())?;
    let archive = builder.into_inner()?;
    docker
        .upload_to_container(
            name,
            Some(
                bollard::query_parameters::UploadToContainerOptionsBuilder::default()
                    .path("/")
                    .build(),
            ),
            bollard::body_full(bytes::Bytes::from(archive)),
        )
        .await
        .map_err(|e| format!("uploading the NATS config failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the ACL NATS container failed: {e}"))?;
    let inspect = docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting the ACL NATS container failed: {e}"))?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get("4222/tcp").cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        return Err("the ACL NATS container published no host port".into());
    }
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// Force-removes one container, ignoring errors — the cleanup path.
pub async fn remove_container(docker: &bollard::Docker, name: &str) {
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
        // logged, never swallowed: a failed cleanup must be visible, or
        // the machine silts up with test containers
        eprintln!("removing the container {name} failed: {e}");
    }
}

/// Asserts the named containers are gone from the engine — the
/// zero-containers proof a teardown owes, after a successful teardown
/// or a panicked scenario alike. Scoped to the caller's own names, so
/// a parallel test's containers are neither asserted nor touched.
pub async fn assert_containers_gone(docker: &bollard::Docker, names: &[String]) {
    for name in names {
        match docker.inspect_container(name, None).await {
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            other => panic!("the container {name} must be gone after teardown, got {other:?}"),
        }
    }
}

/// Polls until one environment saw at least `want` destroy attempts at
/// the stub sandbox. The finalize's order is terminal transition first,
/// teardown second — the run reads `succeeded` strictly before its
/// environment's destroy is served — so a test waits for the teardown
/// instead of assuming the ordering (the CI flake this fixes: the assert
/// fired in the window between the two).
pub async fn await_destroy_attempts(stack: &Stack, env_id: Uuid, want: usize) {
    for _ in 0..100 {
        let attempts = stack
            .stubs
            .destroys
            .lock()
            .unwrap()
            .iter()
            .filter(|id| **id == env_id)
            .count();
        if attempts >= want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the environment {env_id} never saw {want} destroy attempt(s)");
}

/// Polls until the stub sandbox's workspace for one environment is gone —
/// the same finalize ordering as [`await_destroy_attempts`], observed at
/// the workspace instead of the call log.
pub async fn await_workspace_gone(stack: &Stack, env_id: Uuid) {
    for _ in 0..100 {
        if stack.workspaces.lock().unwrap().get(&env_id).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the environment {env_id}'s workspace is still there after the run closed");
}

/// A platform bearer token with the principal it speaks for.
pub struct Token {
    /// The opaque PASETO token.
    pub token: String,
    /// The principal id.
    pub principal_id: Uuid,
}

/// The test knobs and observations of the two HTTP-boundary stubs: the
/// ordered cross-stub call log, the destroy attempts, and the gates that
/// hold a launch mid-pipeline or a turn mid-stream for the race tests.
#[derive(Debug, Default, Clone)]
pub struct StubControls {
    /// The ordered cross-stub call log: `session-stop:<id>` and
    /// `env-destroy:<id>` entries, in the order the stubs served them.
    pub calls: Arc<std::sync::Mutex<Vec<String>>>,
    /// Every destroy attempt the stub sandbox served, by env id —
    /// successes, failures and 404s alike, so a test counts attempts.
    pub destroys: Arc<std::sync::Mutex<Vec<Uuid>>>,
    /// When set, the stub sandbox fails every destroy with a 500.
    pub fail_destroy: Arc<std::sync::atomic::AtomicBool>,
    /// When set, the stub sandbox holds every create response until
    /// `create_release` fires — the launch parks mid-pipeline.
    pub hold_creates: Arc<std::sync::atomic::AtomicBool>,
    /// Notified when a held create arrived.
    pub create_seen: Arc<tokio::sync::Notify>,
    /// Releases the held create.
    pub create_release: Arc<tokio::sync::Notify>,
    /// When set, the stub harness holds every turn's stream open until
    /// the stop route (or the test, through `turn_gates`) releases it.
    pub hold_turns: Arc<std::sync::atomic::AtomicBool>,
    /// The held turns, by session id.
    pub turn_gates:
        Arc<std::sync::Mutex<std::collections::HashMap<Uuid, Arc<tokio::sync::Notify>>>>,
}

/// The whole stack under test.
pub struct Stack {
    /// The iam API base URL (the real iam, in process).
    pub iam_base: String,
    /// The bootstrap admin's token.
    pub admin: Token,
    /// The launcher daemon's base URL.
    pub launcher_base: String,
    /// The stub sandbox's base URL.
    pub sandbox_base: String,
    /// The stub harness's base URL.
    pub harness_base: String,
    /// The engine client, for container cleanup.
    pub docker: bollard::Docker,
    /// The containers, for cleanup.
    pub containers: Vec<Container>,
    /// The launcher's store, for seeding and asserting.
    pub store: aioverload_launcher::state::Store,
    /// The launcher artifacts' in-memory object store — the same instance
    /// the pipeline uploads through, so tests can read what landed.
    pub object_store: Arc<aioverload_shared::object_store::memory::InMemory>,
    /// The real harness's session store, when the integrated stack booted
    /// it — the turn's durable events are read from here while the run's
    /// stream is still open.
    pub harness_store: Option<aioverload_harness::session::SessionStore>,
    /// The harness rollout log's on-disk directory, when the real
    /// harness is booted (`boot_integrated_stack`).
    pub rollout_dir: Option<std::path::PathBuf>,
    /// The stub sandbox's workspaces, for teardown assertions.
    pub workspaces: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
    /// The stubs' knobs and observations (the race tests drive them; the
    /// integrated stack leaves them at their defaults).
    pub stubs: StubControls,
    /// The iam database pool, for the record-side expiry probe.
    pub iam_pool: sqlx::PgPool,
    /// The platform signing authority, for locally minted broken chains.
    pub authority: Arc<aioverload_iam::TokenAuthority>,
    /// The NATS URL, for bus subscriptions.
    pub nats_url: String,
    /// The event bus every face of the stack shares (commands, replies,
    /// lifecycle, audit).
    pub bus: EventBus,
    /// iam's token signing public key, for assembling extra guard
    /// instances in the command-face tests.
    pub signing_public: String,
    /// The launcher database URL, for the broken-store fail-closed proof.
    pub launcher_db_url: String,
    /// The daemon's server task.
    pub daemon: tokio::task::JoinHandle<TestResult<()>>,
    /// The launcher's NATS command-face task, when the stack serves one.
    pub command_task: Option<tokio::task::JoinHandle<()>>,
    /// The real sandbox's NATS command-face task, when the integrated
    /// stack serves one.
    pub sandbox_command_task: Option<tokio::task::JoinHandle<()>>,
    /// The real harness's NATS command-face task, when the integrated
    /// stack serves one.
    pub harness_command_task: Option<tokio::task::JoinHandle<()>>,
    /// The stub sandbox's server task.
    pub sandbox_task: tokio::task::JoinHandle<TestResult<()>>,
    /// The stub harness's server task.
    pub harness_task: tokio::task::JoinHandle<TestResult<()>>,
    /// The iam server task.
    pub iam_server: tokio::task::JoinHandle<TestResult<()>>,
    /// The worker outbox relays (`iam_outbox`, `launcher_outbox`, and, on
    /// the integrated stack, `sandbox_outbox`).
    pub relay_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Keeps the relays' shutdown channels open until the stack drops.
    pub _relay_shutdowns: Vec<tokio::sync::watch::Sender<bool>>,
}

impl Stack {
    /// Exchanges credentials for a real token through iam's own door.
    pub async fn exchange_password(&self, username: &str, password: &str) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await?;
        if !status.is_success() {
            return Err(format!("the exchange for `{username}` failed: {status} {body}").into());
        }
        Ok(Token {
            token: body["token"].as_str().expect("the token").to_string(),
            principal_id: body["principal_id"]
                .as_str()
                .expect("the principal id")
                .parse()?,
        })
    }

    /// A raw HTTP client for the launcher API.
    pub fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap()
    }

    /// Stops the stack's background outbox relays so a test can drive
    /// `OutboxRelay::pump_once` deterministically on its own.
    pub async fn stop_relays(&mut self) {
        for stop in self._relay_shutdowns.drain(..) {
            let _ = stop.send(true);
        }
        for task in self.relay_tasks.drain(..) {
            let _ = task.await;
        }
    }

    /// Tears the stack down, leaving nothing behind on the engine. The
    /// cleanup itself runs in the Drop guard below, so the explicit
    /// teardown and a panic mid-scenario take exactly one path.
    pub async fn teardown(self) -> TestResult<()> {
        drop(self);
        Ok(())
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.daemon.abort();
        if let Some(command_task) = &self.command_task {
            command_task.abort();
        }
        if let Some(sandbox_command_task) = &self.sandbox_command_task {
            sandbox_command_task.abort();
        }
        if let Some(harness_command_task) = &self.harness_command_task {
            harness_command_task.abort();
        }
        self.sandbox_task.abort();
        self.harness_task.abort();
        self.iam_server.abort();
        for relay in &self.relay_tasks {
            relay.abort();
        }
        if self.containers.is_empty() {
            return;
        }
        // the cleanup for both ends: the explicit teardown drops the
        // stack, a panic unwinds through it — either way the containers
        // are still registered here, and this guard is what removes
        // them. The removal needs async, but Drop cannot await — a
        // dedicated thread runs its own runtime and this thread joins
        // it, so the containers are gone before the stack is.
        let names: Vec<String> = self
            .containers
            .iter()
            .map(|container| container.name.clone())
            .collect();
        let done = std::thread::spawn(move || {
            let docker = match bollard::Docker::connect_with_defaults() {
                Ok(docker) => docker,
                Err(e) => {
                    eprintln!("reaching the container engine for the panic cleanup failed: {e}");
                    return;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the panic-cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                // bollard's negotiate_version consumes the client and
                // returns it with the engine version pinned
                let docker = match docker.negotiate_version().await {
                    Ok(docker) => docker,
                    Err(e) => {
                        eprintln!("negotiating the container engine version failed: {e}");
                        return;
                    }
                };
                for name in &names {
                    remove_container(&docker, name).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the panic-cleanup thread failed");
        }
    }
}

/// The four databases and the bus URL every stack shares: one Postgres
/// container holds one database per service (sqlx keeps one migration
/// history table per database), one NATS (with JetStream, for the command
/// faces) carries the audit trail, the lifecycle events and the commands.
struct Datastores {
    iam_db_url: String,
    launcher_db_url: String,
    harness_db_url: String,
    sandbox_db_url: String,
    nats_url: String,
    /// The operator-mode material, when the stack boots operator-mode
    /// (ADR-0021 — the deployment suite).
    operator: Option<OperatorFixture>,
}

impl Datastores {
    /// The bus options for an in-process service: the plain URL without an
    /// operator; with one, a fixture-minted wide-scope service credential —
    /// the platform services' own authentication, distinct from the
    /// per-deployment credentials the deployment suite proves.
    fn service_bus_options(&self) -> TestResult<aioverload_events::BusOptions> {
        let options = aioverload_events::BusOptions::new(self.nats_url.clone());
        match &self.operator {
            Some(operator) => Ok(options.with_auth_credential(operator.service_credential()?)),
            None => Ok(options),
        }
    }
}

/// How the stack's NATS boots.
enum NatsBoot {
    /// A plain JetStream NATS, no authentication (every suite but the
    /// deployment one).
    Plain,
    /// The ACL-enforcing config (the in-process stack rides its
    /// `no_auth_user`).
    Acl(String),
    /// Operator mode with a full resolver (ADR-0021): the fixture generates
    /// the platform material with iam's own bootstrap, seeds the SYS
    /// account, pushes the platform account JWT, and every connection —
    /// services and bridges alike — authenticates with an account-signed
    /// user JWT.
    Operator,
}

/// The operator-mode material of a stack (ADR-0021): generated at boot,
/// shared by the iam operator config and the service bus credentials. The
/// seeds never leave the fixture.
pub struct OperatorFixture {
    /// The bootstrap material (its Debug redacts the seeds).
    pub material: aioverload_iam::operator::BootstrapMaterial,
    /// The runtime custody: mints the service users, pushes account JWTs.
    pub custody: std::sync::Arc<aioverload_iam::operator::OperatorCustody>,
}

impl OperatorFixture {
    /// One wide-scope service credential for an in-process service bus. A
    /// fresh user per call; the TTL outlives the test.
    pub fn service_credential(&self) -> TestResult<aioverload_events::bus::AuthCredential> {
        let minted = self.custody.mint_deployment_user(
            Uuid::now_v7(),
            aioverload_iam::nats_creds::UserIdentity::Fresh,
            &aioverload_iam::nats_creds::NatsScope::empty()
                .publishing(">")
                .subscribing(">"),
            Duration::from_secs(3600),
        )?;
        Ok(aioverload_events::bus::AuthCredential::new(
            minted.user_jwt,
            minted.user_seed.expect("a fresh mint carries the seed"),
        ))
    }
}

/// Boots the Postgres and NATS containers and creates the per-service
/// databases. Every started container is pushed into `started` first, so
/// a boot failure lets the caller clean up.
async fn boot_datastores(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
    nats_boot: NatsBoot,
) -> TestResult<Datastores> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let postgres = start_container(
        docker,
        &format!("launcher-test-pg-{run}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    started.push(postgres);
    let mut operator = None;
    let nats = match nats_boot {
        NatsBoot::Acl(config) => {
            start_acl_nats(docker, &format!("launcher-test-nats-{run}"), &config).await?
        }
        NatsBoot::Plain => {
            start_container(
                docker,
                &format!("launcher-test-nats-{run}"),
                "nats:2.12.4",
                "4222/tcp",
                vec![],
                vec!["-js".into()],
            )
            .await?
        }
        NatsBoot::Operator => {
            let material = aioverload_iam::operator::generate_bootstrap()?;
            let custody = std::sync::Arc::new(material.custody()?);
            let resolver_dir = "/tmp/nats-resolver";
            let nats = start_operator_nats(
                docker,
                &format!("launcher-test-nats-{run}"),
                &material.render_server_config(resolver_dir),
                resolver_dir,
                &[(
                    material.sys_account_public_key.clone(),
                    material.sys_account_jwt.clone(),
                )],
            )
            .await?;
            // the platform account joins the resolver, exactly the push
            // production provisioning performs
            let nats_url = format!("nats://127.0.0.1:{}", nats.port);
            let account_jwt = custody.build_account_jwt(&std::collections::BTreeMap::new())?;
            aioverload_iam::operator::push_account_jwt(
                &nats_url,
                &custody,
                &account_jwt,
                5,
                Duration::from_millis(250),
            )
            .await?;
            operator = Some(OperatorFixture { material, custody });
            nats
        }
    };
    started.push(nats);
    let pg_port = &started[0].port;

    // the engine reports started before Postgres accepts connections:
    // poll a real connect, the way the harness's boot does
    let postgres_pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match sqlx::PgPool::connect(&format!(
                "postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres"
            ))
            .await
            {
                Ok(pool) => break pool,
                Err(_not_ready_yet) if attempt < 30 => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    return Err(format!("connecting to the test Postgres failed: {e}").into());
                }
            }
        }
    };
    // literal statements only: CREATE DATABASE cannot bind its name
    sqlx::query("CREATE DATABASE \"iam\"")
        .execute(&postgres_pool)
        .await
        .ok();
    sqlx::query("CREATE DATABASE \"launcher\"")
        .execute(&postgres_pool)
        .await
        .ok();
    sqlx::query("CREATE DATABASE \"harness\"")
        .execute(&postgres_pool)
        .await
        .ok();
    sqlx::query("CREATE DATABASE \"sandbox\"")
        .execute(&postgres_pool)
        .await
        .ok();
    let base = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}");
    Ok(Datastores {
        iam_db_url: format!("{base}/iam"),
        launcher_db_url: format!("{base}/launcher"),
        harness_db_url: format!("{base}/harness"),
        sandbox_db_url: format!("{base}/sandbox"),
        nats_url: format!("nats://127.0.0.1:{}", started[1].port),
        operator,
    })
}

/// Starts the operator-mode NATS for the deployment suite (ADR-0021): the
/// rendered server config and the resolver-seed account JWTs upload into
/// the scratch image before start (no shell in it — the tar pattern), the
/// client port published for the in-process stack. Each
/// `(account_public_key, account_jwt)` pair lands in the resolver directory
/// as `<public_key>.jwt`, the full-resolver layout.
async fn start_operator_nats(
    docker: &bollard::Docker,
    name: &str,
    config: &str,
    resolver_dir: &str,
    resolver_seed_jwts: &[(String, String)],
) -> TestResult<Container> {
    use futures::StreamExt;
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image("nats:2.12.4")
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling nats:2.12.4 failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some("nats:2.12.4".into()),
                cmd: Some(vec!["--config".into(), "/nats.conf".into()]),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(
                        std::iter::once((
                            "4222/tcp".to_string(),
                            Some(vec![bollard::models::PortBinding {
                                host_ip: Some("127.0.0.1".into()),
                                host_port: None,
                            }]),
                        ))
                        .collect(),
                    ),
                    ..bollard::models::HostConfig::default()
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the operator NATS container failed: {e}"))?;
    let mut builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, content: &str| -> TestResult<()> {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, content.as_bytes())?;
        Ok(())
    };
    append("nats.conf", config)?;
    let resolver_prefix = resolver_dir.trim_start_matches('/');
    for (public_key, jwt) in resolver_seed_jwts {
        append(&format!("{resolver_prefix}/{public_key}.jwt"), jwt)?;
    }
    let archive = builder.into_inner()?;
    docker
        .upload_to_container(
            name,
            Some(
                bollard::query_parameters::UploadToContainerOptionsBuilder::default()
                    .path("/")
                    .build(),
            ),
            bollard::body_full(bytes::Bytes::from(archive)),
        )
        .await
        .map_err(|e| format!("uploading the NATS config failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the operator NATS container failed: {e}"))?;
    let inspect = docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting the operator NATS container failed: {e}"))?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get("4222/tcp").cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .ok_or("the operator NATS container has no published port")?;
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// The real iam server in process, booted exactly the way its own API
/// tests boot it: the bootstrap admin, a plain human owner (alice) and a
/// second plain human (bob), plus the admin's real token exchanged
/// through iam's own served door.
struct IamParts {
    iam_base: String,
    iam_server: tokio::task::JoinHandle<TestResult<()>>,
    iam_pool: sqlx::PgPool,
    authority: Arc<aioverload_iam::TokenAuthority>,
    signing_public: String,
    admin: Token,
    iam_relay: tokio::task::JoinHandle<()>,
    iam_relay_stop: tokio::sync::watch::Sender<bool>,
}

/// Boots iam and its database; see [`IamParts`].
async fn boot_iam(datastores: &Datastores) -> TestResult<IamParts> {
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, SERVICE_NAME, ServerAudit};

    let pool = aioverload_iam_server::db::connect(&datastores.iam_db_url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let iam_pool = pool.clone();
    let store = aioverload_iam_server::db::Store::new(pool);

    let authority = aioverload_iam::TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = datastores.iam_db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 1000;
    config.nats.url = Some(datastores.nats_url.clone());
    // operator mode (ADR-0021): the deployment-credential routes go live,
    // with the fixture's material as the custody. The user TTL is short so
    // the deployment suite observes the bridge's half-life renewal within
    // a scenario.
    if let Some(operator) = &datastores.operator {
        config.operator = Some(aioverload_iam_server::state::OperatorConfig {
            url: datastores.nats_url.clone(),
            account_public_key: operator.material.account_public_key.clone(),
            account_signing_seed: aioverload_iam_server::state::RedactedSeed(
                operator.material.account_signing_seed.clone(),
            ),
            operator_seed: aioverload_iam_server::state::RedactedSeed(
                operator.material.operator_seed.clone(),
            ),
            sys_account_seed: aioverload_iam_server::state::RedactedSeed(
                operator.material.sys_account_seed.clone(),
            ),
            user_ttl_seconds: 20,
            push_retries: 3,
            push_retry_delay_ms: 500,
            renew_rate_limit_per_minute: 1000,
            renew_max_skew_seconds: 300,
        });
    }
    config.validate()?;

    let authority = Arc::new(authority);
    let iam_bus = aioverload_events::EventBus::connect(datastores.service_bus_options()?).await?;
    let publisher = aioverload_iam::audit::AuditPublisher::new(iam_bus.clone(), SERVICE_NAME);
    let tokens = authority.clone();
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), Some(publisher)));
    let operator_state = config
        .operator
        .as_ref()
        .map(|operator| operator.build())
        .transpose()?
        .map(Arc::new);
    let state = Arc::new(IamState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
        operator_state,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    // the day-one bootstrap admin — also the launcher's service identity:
    // it holds the delegation scopes the NATS-face pipeline mints with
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
        state
            .store
            .grant_scopes(id, &["events.agent".to_string(), "events.run".to_string()])
            .await?;
    }
    // plain human principals, for the ownership matrix — two scopes each,
    // so a delegation can be a strictly smaller subset
    for (name, password) in [(ALICE_NAME, ALICE_PASSWORD), (BOB_NAME, BOB_PASSWORD)] {
        if state.store.principal_by_name(name).await?.is_none() {
            let hash = state.hasher.hash(password)?;
            let id = Uuid::now_v7();
            state
                .store
                .create_principal(id, "human", name, false, Some(&hash), None)
                .await?;
            state
                .store
                .grant_scopes(id, &["events.agent".to_string(), "events.run".to_string()])
                .await?;
        }
    }
    // iam persists every OTHER service's audit events off the bus
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    aioverload_events::outbox::ensure_events_stream(&iam_bus, "IAM_AUDIT", &["iam.v0.audit.>"])
        .await?;
    let (iam_relay_stop, iam_relay_stopping) = tokio::sync::watch::channel(false);
    let iam_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            state.store.clone(),
            iam_bus,
            "launcher-test-iam",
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

    // the admin's real token, through iam's own served door
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/tokens/exchange"))
        .json(&json!({ "username": "admin", "password": ADMIN_PASSWORD }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if !status.is_success() {
        return Err(format!("the admin token exchange failed: {status} {body}").into());
    }
    let admin = Token {
        token: body["token"].as_str().expect("the admin token").to_string(),
        principal_id: body["principal_id"]
            .as_str()
            .expect("the admin principal id")
            .parse()?,
    };

    Ok(IamParts {
        iam_base,
        iam_server,
        iam_pool,
        authority,
        signing_public,
        admin,
        iam_relay,
        iam_relay_stop,
    })
}

/// Assembles the launcher's consumer-side guard over the real iam: the
/// committed Cedar baseline from this service's contracts, fresh
/// principal and delegation reads, the run-ownership resolver over the
/// launcher's own store, every decision published on the bus.
pub fn launcher_guard(
    iam_base: &str,
    signing_public: &str,
    launcher_store: &aioverload_launcher::state::Store,
    bus: &aioverload_events::EventBus,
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

/// Builds the launcher daemon over its configuration and serves the
/// guarded router on an ephemeral localhost port — plus the NATS command
/// face when the configuration enables it (the returned optional task).
async fn boot_launcher(
    launcher_config: aioverload_launcher::config::LauncherConfig,
    launcher_store: aioverload_launcher::state::Store,
    iam_base: &str,
    signing_public: &str,
    datastores: &Datastores,
    object_store: Arc<aioverload_shared::object_store::memory::InMemory>,
) -> TestResult<(
    String,
    tokio::task::JoinHandle<TestResult<()>>,
    Option<tokio::task::JoinHandle<()>>,
)> {
    let registry =
        aioverload_launcher::config::HarnessRegistry::assemble(&launcher_config.catalog)?;
    let bus = aioverload_events::EventBus::connect(datastores.service_bus_options()?).await?;
    let guard_state = launcher_guard(iam_base, signing_public, &launcher_store, &bus)?;
    let read_timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let iam_client =
        aioverload_launcher::IamClient::new(iam_base, read_timeouts.0, read_timeouts.1)?;
    let command_config = launcher_config.commands.clone();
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
    // the NATS command face, when enabled: the same composition the daemon
    // wires (the committed Cedar baseline, the real iam ports, the R3A
    // store, the run-owner resolver)
    let command_task = if command_config.enabled {
        let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
        let replies = aioverload_launcher::commands::ReplyPublisher::new(
            bus.clone(),
            aioverload_launcher::guard::SERVICE,
        );
        let command_guard = Arc::new(aioverload_launcher::commands::assemble_guard(
            aioverload_launcher::guard::TokenVerifier::from_public_key(signing_public)?,
            aioverload_launcher::guard::IamDelegationSource::new(
                iam_base,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            authorizer,
            Arc::new(aioverload_iam::audit::AuditPublisher::new(
                bus.clone(),
                aioverload_launcher::guard::SERVICE,
            )),
            launcher_store,
            replies,
            aioverload_launcher::guard::SERVICE,
        ));
        let handler = Arc::new(aioverload_launcher::commands::CommandHandler::new(
            launcher.clone(),
            command_token,
        ));
        Some(
            aioverload_launcher::commands::serve_durable(
                command_guard,
                handler,
                bus.clone(),
                &command_stream,
                &command_durable,
            )
            .await?,
        )
    } else {
        None
    };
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

/// Boots the whole stack behind the two HTTP-boundary stubs. Every
/// started container is pushed into `started` first, so a boot failure
/// lets the caller clean up. `serve_commands` toggles the launcher's NATS
/// command face — the fail-closed tests boot with it off, so only the
/// broken instance under test serves.
pub async fn boot_stack(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
    bin_dir: Option<&std::path::Path>,
    serve_commands: bool,
) -> TestResult<Stack> {
    let datastores = boot_datastores(docker, started, NatsBoot::Plain).await?;
    let iam = boot_iam(&datastores).await?;
    let iam_base = iam.iam_base.clone();
    let signing_public = iam.signing_public.clone();
    let launcher_db_url = datastores.launcher_db_url.clone();

    // --- the stub sandbox: the sandbox API's contract, local execution --
    let stubs = StubControls::default();
    let sandbox = StubSandbox::start(&stubs).await?;
    let sandbox_base = sandbox.base.clone();
    let sandbox_task = sandbox.task;

    // --- the stub harness: the ours-harness session API's contract ------
    let harness = StubHarness::start(&stubs).await?;
    let harness_base = harness.base.clone();
    let harness_task = harness.task;

    // --- the launcher daemon, the guarded router over the same bus -----
    let launcher_pool = aioverload_launcher::state::connect(&launcher_db_url).await?;
    aioverload_launcher::state::migrate(&launcher_pool).await?;
    let launcher_store = aioverload_launcher::state::Store::new(launcher_pool);
    let object_store = Arc::new(aioverload_shared::object_store::memory::InMemory::new());

    let mut launcher_config = test_config(
        &iam_base,
        &datastores.nats_url,
        &sandbox_base,
        &harness_base,
        &signing_public,
        &launcher_db_url,
        bin_dir,
    );
    // the NATS-face pipeline drives with the launcher's service credential
    // (the admin, granted the delegation scopes at boot)
    launcher_config.sandbox.service_token = Some(iam.admin.token.clone());
    launcher_config.commands.enabled = serve_commands;
    let (launcher_base, daemon, command_task) = boot_launcher(
        launcher_config,
        launcher_store.clone(),
        &iam_base,
        &signing_public,
        &datastores,
        object_store.clone(),
    )
    .await?;

    let bus = EventBus::connect(datastores.service_bus_options()?).await?;
    aioverload_events::outbox::ensure_events_stream(
        &bus,
        "LAUNCHER_EVENTS",
        &["agent.v0.>", "run.v0.>"],
    )
    .await?;
    let (launcher_relay_stop, launcher_relay_stopping) = tokio::sync::watch::channel(false);
    let launcher_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            launcher_store.clone(),
            bus.clone(),
            "launcher-test-worker",
        )
        .with_poll_interval(Duration::from_millis(25)),
        launcher_relay_stopping,
    );
    let stack = Stack {
        iam_base,
        admin: iam.admin,
        launcher_base,
        sandbox_base,
        harness_base,
        docker: docker.clone(),
        containers: std::mem::take(started),
        store: launcher_store,
        object_store,
        harness_store: None,
        rollout_dir: None,
        workspaces: sandbox.workspaces,
        stubs,
        iam_pool: iam.iam_pool,
        authority: iam.authority,
        nats_url: datastores.nats_url.clone(),
        bus,
        signing_public: signing_public.clone(),
        launcher_db_url: launcher_db_url.clone(),
        daemon,
        command_task,
        sandbox_command_task: None,
        harness_command_task: None,
        sandbox_task,
        harness_task,
        iam_server: iam.iam_server,
        relay_tasks: vec![iam.iam_relay, launcher_relay],
        _relay_shutdowns: vec![iam.iam_relay_stop, launcher_relay_stop],
    };
    Ok(stack)
}

/// The launcher's configuration for the tests: the committed catalog plus
/// the test-only fake-harness extras, profiles for every adapter kind, and
/// the iam/sandbox/harness URLs of the stack.
pub fn test_config(
    iam_base: &str,
    nats_url: &str,
    sandbox_base: &str,
    harness_base: &str,
    signing_public: &str,
    db_url: &str,
    bin_dir: Option<&std::path::Path>,
) -> aioverload_launcher::config::LauncherConfig {
    use aioverload_launcher::config::{CatalogConfig, LauncherConfig};
    let mut config = LauncherConfig::default();
    config.iam.url = iam_base.to_string();
    config.iam.delegation_scopes = vec!["events.agent".to_string()];
    config.events.nats_url = Some(nats_url.to_string());
    config.guard.token_public_key = signing_public.to_string();
    config.db.url = db_url.to_string();
    config.sandbox.url = sandbox_base.to_string();
    // the stubs serve HTTP only: the launcher→sandbox leg stays HTTP in
    // these stacks (the NATS leg is proven against the real sandbox in the
    // command-face suite)
    config.sandbox.transport = aioverload_launcher::config::SandboxTransport::Http;
    config.harness_api.url = harness_base.to_string();
    // the stub harness serves HTTP only: the launcher→harness leg stays
    // HTTP in these stacks (the NATS leg is proven against the real harness
    // in the integrated suite)
    config.harness_api.transport = aioverload_launcher::config::HarnessTransport::Http;
    // the graceful session stop rides the launcher's own service token;
    // the stub harness authenticates nothing, and the race tests want the
    // bounded grace short
    config.harness_api.service_token = Some("launcher-test-service-token".to_string());
    config.harness_api.stop_timeout_ms = 2_000;
    config.harness_api.stop_grace_ms = 50;
    // the committed catalog plus the fake harnesses the tests execute
    let mut catalog = CatalogConfig::default();
    if let Some(fake_dir) = bin_dir {
        let fake_dir = fake_dir.display().to_string();
        catalog.harnesses.push(fake_harness_entry(
            "fake-acp",
            "acp",
            "acp",
            &format!("{fake_dir}/fake-acp.sh"),
            &[],
        ));
        catalog.harnesses.push(fake_harness_entry(
            "fake-claude",
            "claude-cli",
            "claude-stream-json",
            &format!("{fake_dir}/fake-claude.sh"),
            &["-p", "{prompt}", "--bare", "--output-format", "stream-json"],
        ));
        catalog.harnesses.push(fake_harness_entry(
            "fake-pi",
            "pi-rpc",
            "pi-rpc-jsonl",
            &format!("{fake_dir}/fake-pi.sh"),
            &["--mode", "rpc", "--no-session"],
        ));
    }
    config.catalog = catalog;
    // profiles: every kind gets one, with a minimal environment
    for (harness, toolset) in [
        ("ours", "node"),
        ("fake-acp", "node"),
        ("fake-claude", "node"),
        ("fake-pi", "node"),
    ] {
        let mut profile = aioverload_launcher::config::HarnessProfile::default();
        profile.manifest.toolsets = vec![toolset.to_string()];
        config.profiles.insert(harness.to_string(), profile);
    }
    config
}

/// One catalog entry for a fake harness the tests execute for real.
pub fn fake_harness_entry(
    id: &str,
    kind: &str,
    protocol: &str,
    command: &str,
    args: &[&str],
) -> aioverload_launcher::config::HarnessEntry {
    aioverload_launcher::config::HarnessEntry {
        id: id.to_string(),
        name: format!("{id} (test fake)"),
        description: "A test fake executing the real protocol shape on the host.".to_string(),
        kind: aioverload_launcher::harnesses::HarnessKind::parse(kind).unwrap(),
        protocol: protocol.to_string(),
        command: command.to_string(),
        args: args.iter().map(|a| a.to_string()).collect(),
        env: Default::default(),
        capabilities: vec!["test-fake".to_string()],
    }
}

/// The stub sandbox: the sandbox API's contract over a local workspace
/// directory and real local process execution. The launcher drives it
/// with the real `SandboxClient` — only the daemon behind the HTTP
/// boundary is a double.
pub struct StubSandbox {
    /// The base URL.
    pub base: String,
    /// The server task.
    pub task: tokio::task::JoinHandle<TestResult<()>>,
    /// The workspaces, by env id.
    pub workspaces: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
}

impl StubSandbox {
    /// Boots the stub on an ephemeral port.
    pub async fn start(controls: &StubControls) -> TestResult<Self> {
        use axum::extract::{Path, State};
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let workspaces: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>> =
            Arc::default();
        let state = workspaces.clone();
        let state_for_routes = state.clone();

        async fn workspace_of(
            state: &Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
            id: Uuid,
        ) -> TestResult<std::path::PathBuf> {
            state
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .ok_or_else(|| format!("no such environment: {id}").into())
        }

        let ws = state_for_routes.clone();
        let controls_for_create = controls.clone();
        let create = post(move |State(_s): State<Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>>, axum::Json(manifest): axum::Json<aioverload_sandbox::manifest::Manifest>| {
            let ws = ws.clone();
            let controls = controls_for_create.clone();
            async move {
                manifest.validate()?;
                let env_id = Uuid::now_v7();
                let root = std::env::temp_dir().join(format!("launcher-stub-env-{env_id}"));
                std::fs::create_dir_all(&root)?;
                ws.lock().unwrap().insert(env_id, root.clone());
                // the held create: the launch parks mid-pipeline, after
                // the environment exists but before the response reaches
                // it — the race tests stop the run in that window
                if controls
                    .hold_creates
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    controls.create_seen.notify_one();
                    controls.create_release.notified().await;
                }
                let record = serde_json::json!({
                    "env_id": env_id,
                    "name": manifest.name,
                    "owner": manifest.owner,
                    "created_at": chrono::Utc::now().to_rfc3339(),
                    "status": "ready",
                    "network": { "name": format!("stub-{env_id}"), "internal": true },
                    "workspace_volume": format!("stub-ws-{env_id}"),
                    "primary_container": format!("stub-{env_id}"),
                    "toolsets": [],
                    "services": [],
                });
                Ok::<_, StubError>((
                    axum::http::StatusCode::CREATED,
                    axum::Json(record),
                ))
            }
        });

        let ws = state_for_routes.clone();
        let inspect = get(
            move |State(_s): State<
                Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
            >,
                  Path(id): Path<Uuid>| {
                let ws = ws.clone();
                async move {
                    let root = workspace_of(&ws, id).await?;
                    let record = serde_json::json!({
                        "env_id": id,
                        "name": format!("stub-{id}"),
                        "owner": "stub",
                        "created_at": chrono::Utc::now().to_rfc3339(),
                        "status": "ready",
                        "network": { "name": format!("stub-{id}"), "internal": true },
                        "workspace_volume": format!("stub-ws-{id}"),
                        "primary_container": format!("stub-{id}"),
                        "toolsets": [],
                        "services": [],
                        "workspace": root.display().to_string(),
                    });
                    let _ = _s;
                    Ok::<_, StubError>(axum::Json(record))
                }
            },
        );

        let ws = state_for_routes.clone();
        let exec = post(move |State(_s): State<Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>>, Path(id): Path<Uuid>, axum::Json(request): axum::Json<aioverload_sandbox::http::ExecRequest>| {
            let ws = ws.clone();
            async move {
                let root = workspace_of(&ws, id).await?;
                if request.cmd.is_empty() {
                    return Err(StubError("the command must not be empty".to_string()));
                }
                // real local execution, the workspace as the working
                // directory — the same NDJSON event stream the real
                // sandbox's exec route answers with. The sandbox's
                // in-container workspace is `/workspace`; the stub maps
                // that prefix onto its local tempdir, the same way the
                // real sandbox serves it inside the container
                let map_arg = |arg: &str| -> String {
                    let prefix = format!("{}/", aioverload_launcher::harnesses::WORKSPACE.trim_end_matches('/'));
                    match arg.strip_prefix(&prefix) {
                        // strip the prefix with its slash: an absolute
                        // remainder would discard the workspace root
                        Some(relative) => root.join(relative).to_string_lossy().into_owned(),
                        None => arg.to_string(),
                    }
                };
                let mut command = tokio::process::Command::new(&request.cmd[0]);
                command
                    .args(request.cmd[1..].iter().map(|arg| map_arg(arg)))
                    .current_dir(&root)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let mut child = command.spawn()?;
                let mut stdout = child.stdout.take().expect("piped stdout");
                let mut stderr = child.stderr.take().expect("piped stderr");
                let (tx, rx) = tokio::sync::mpsc::channel::<aioverload_sandbox::exec::ExecEvent>(64);
                let tx_for_stdout = tx.clone();
                let tx_for_stderr = tx.clone();
                let tx_for_exit = tx.clone();
                drop(tx);
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buffer = [0u8; 4096];
                    loop {
                        let read = stdout.read(&mut buffer).await?;
                        if read == 0 {
                            break;
                        }
                        let _ = tx_for_stdout
                            .send(aioverload_sandbox::exec::ExecEvent::Stdout {
                                text: String::from_utf8_lossy(&buffer[..read]).into_owned(),
                            })
                            .await;
                    }
                    Ok::<_, std::io::Error>(())
                });
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buffer = [0u8; 4096];
                    loop {
                        let read = stderr.read(&mut buffer).await?;
                        if read == 0 {
                            break;
                        }
                        let _ = tx_for_stderr
                            .send(aioverload_sandbox::exec::ExecEvent::Stderr {
                                text: String::from_utf8_lossy(&buffer[..read]).into_owned(),
                            })
                            .await;
                    }
                    Ok::<_, std::io::Error>(())
                });
                tokio::spawn(async move {
                    let status = child.wait().await?;
                    let _ = tx_for_exit
                        .send(aioverload_sandbox::exec::ExecEvent::Exit {
                            code: status.code().unwrap_or(-1),
                        })
                        .await;
                    Ok::<_, std::io::Error>(())
                });
                // the response streams live, the way the real sandbox's
                // exec route does: the readers and the waiter feed the
                // channel as they happen, and the stream ends when the
                // last sender drops — a long-running harness stays
                // streaming, not pending
                let stream = futures::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|event| {
                        let mut line = serde_json::to_vec(&event).unwrap_or_default();
                        line.push(b'\n');
                        (Ok::<Vec<u8>, std::io::Error>(line), rx)
                    })
                });
                let response = (
                    axum::http::StatusCode::OK,
                    [(
                        axum::http::header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("application/x-ndjson"),
                    )],
                    axum::body::Body::from_stream(stream),
                )
                    .into_response();
                Ok::<_, StubError>(response)
            }
        });

        let ws = state_for_routes.clone();
        let files =
            post(
                move |State(_s): State<
                    Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
                >,
                      Path(id): Path<Uuid>,
                      axum::Json(request): axum::Json<
                    aioverload_sandbox::http::CopyFilesRequest,
                >| {
                    let ws = ws.clone();
                    let engine = engine.clone();
                    async move {
                        let root = workspace_of(&ws, id).await?;
                        match request.direction {
                            aioverload_sandbox::http::CopyDirection::In => {
                                let mut copied = 0;
                                for file in &request.files {
                                    let contents = engine.decode(&file.content_base64)?;
                                    let path = root.join(&file.path);
                                    if let Some(parent) = path.parent() {
                                        std::fs::create_dir_all(parent)?;
                                    }
                                    std::fs::write(&path, &contents)?;
                                    copied += 1;
                                }
                                Ok::<_, StubError>((
                                    axum::http::StatusCode::OK,
                                    axum::Json(
                                        serde_json::json!({ "copied": copied, "files": [] }),
                                    ),
                                ))
                            }
                            aioverload_sandbox::http::CopyDirection::Out => {
                                let mut files = Vec::new();
                                for path in &request.paths {
                                    let contents = std::fs::read(root.join(path))?;
                                    files.push(serde_json::json!({
                                        "path": path,
                                        "content_base64": engine.encode(contents),
                                    }));
                                }
                                Ok((
                                    axum::http::StatusCode::OK,
                                    axum::Json(serde_json::json!({ "files": files })),
                                ))
                            }
                        }
                    }
                },
            );

        let ws = state_for_routes.clone();
        let controls_for_destroy = controls.clone();
        let destroy = axum::routing::delete(
            move |State(_s): State<
                Arc<std::sync::Mutex<std::collections::HashMap<Uuid, std::path::PathBuf>>>,
            >,
                  Path(id): Path<Uuid>| {
                let ws = ws.clone();
                let controls = controls_for_destroy.clone();
                async move {
                    // every attempt is logged before the outcome, so a
                    // test counts exactly what the launcher tried
                    controls
                        .calls
                        .lock()
                        .unwrap()
                        .push(format!("env-destroy:{id}"));
                    controls.destroys.lock().unwrap().push(id);
                    if controls
                        .fail_destroy
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        return Err(StubError(
                            "the stub sandbox's destroy is failing on purpose".to_string(),
                        ));
                    }
                    let root = ws.lock().unwrap().remove(&id);
                    match root {
                        Some(root) => {
                            let _ = std::fs::remove_dir_all(root);
                            Ok(axum::http::StatusCode::NO_CONTENT.into_response())
                        }
                        // the real daemon 404s an unknown environment —
                        // the reconciler's "already gone" confirmation
                        None => Ok((
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(
                                serde_json::json!({ "error": format!("no such environment: {id}") }),
                            ),
                        )
                            .into_response()),
                    }
                }
            },
        );

        let app = axum::Router::new()
            .route("/v0/envs", create)
            .route("/v0/envs/{id}", inspect.delete(destroy))
            .route("/v0/envs/{id}/exec", exec)
            .route("/v0/envs/{id}/files", files)
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await?;
            Ok(())
        });
        Ok(StubSandbox {
            base: format!("http://{addr}"),
            task,
            workspaces,
        })
    }
}

/// The stub harness: the ours-harness session API's contract, one canned
/// turn in the platform's run event vocabulary. The wire is the real
/// daemon's: the session record answers the create, the message turn
/// streams one event per line.
pub struct StubHarness {
    /// The base URL.
    pub base: String,
    /// The server task.
    pub task: tokio::task::JoinHandle<TestResult<()>>,
}

impl StubHarness {
    /// Boots the stub on an ephemeral port.
    pub async fn start(controls: &StubControls) -> TestResult<Self> {
        use axum::extract::Path;
        use axum::response::IntoResponse;
        use axum::routing::post;
        let sessions: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, ()>>> = Arc::default();
        let sessions_for_create = sessions.clone();
        let sessions_for_messages = sessions.clone();
        let sessions_for_stop = sessions.clone();

        let create = post(move |axum::Json(request): axum::Json<Value>| {
            let sessions = sessions_for_create.clone();
            async move {
                let _ = request;
                let session_id = Uuid::now_v7();
                sessions.lock().unwrap().insert(session_id, ());
                // the real daemon answers with the created session record
                (
                    axum::http::StatusCode::CREATED,
                    axum::Json(serde_json::json!({ "id": session_id })),
                )
            }
        });

        let controls_for_messages = controls.clone();
        let messages = post(
            move |Path(id): Path<Uuid>, axum::Json(request): axum::Json<Value>| {
                let sessions = sessions_for_messages.clone();
                let controls = controls_for_messages.clone();
                async move {
                    let known = sessions.lock().unwrap().contains_key(&id);
                    if !known {
                        return (
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({ "error": "no such session" })),
                        )
                            .into_response();
                    }
                    let _ = request;
                    // one canned turn in the real envelope and the
                    // platform's vocabulary (ADR-0011): the event id with
                    // the kind-tagged payload inside `data`
                    let events = [
                        json!({
                            "id": Uuid::now_v7(),
                            "data": { "kind": "message", "data": {
                                "session_id": id, "seq": 1, "at": chrono::Utc::now().to_rfc3339(),
                                "message_id": Uuid::now_v7(), "content": "the stub harness answers",
                            }},
                        }),
                        json!({
                            "id": Uuid::now_v7(),
                            "data": { "kind": "agent_message", "data": {
                                "session_id": id, "seq": 2, "at": chrono::Utc::now().to_rfc3339(),
                                "message_id": Uuid::now_v7(), "content": "the stub harness answers",
                            }},
                        }),
                        json!({
                            "id": Uuid::now_v7(),
                            "data": { "kind": "exit", "data": {
                                "session_id": id, "seq": 3, "at": chrono::Utc::now().to_rfc3339(),
                                "turn_id": Uuid::now_v7(), "reason": "completed",
                            }},
                        }),
                    ];
                    let lines: Vec<String> =
                        events.iter().map(|event| format!("{event}\n")).collect();
                    // the held turn: the stream stays open after the
                    // canned events until the stop route (or the test,
                    // through the controls) releases the gate — the way
                    // the real daemon's turn runs until it ends or is
                    // cancelled
                    let gate = if controls
                        .hold_turns
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        let gate = Arc::new(tokio::sync::Notify::new());
                        controls.turn_gates.lock().unwrap().insert(id, gate.clone());
                        Some(gate)
                    } else {
                        None
                    };
                    let stream = futures::stream::unfold(
                        (lines.into_iter(), gate, controls.clone(), id),
                        |(mut lines, gate, controls, id)| async move {
                            if let Some(line) = lines.next() {
                                return Some((
                                    Ok::<Vec<u8>, std::io::Error>(line.into_bytes()),
                                    (lines, gate, controls, id),
                                ));
                            }
                            if let Some(gate) = gate {
                                gate.notified().await;
                                controls.turn_gates.lock().unwrap().remove(&id);
                            }
                            None
                        },
                    );
                    (
                        axum::http::StatusCode::OK,
                        [(
                            axum::http::header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("application/x-ndjson"),
                        )],
                        axum::body::Body::from_stream(stream),
                    )
                        .into_response()
                }
            },
        );

        // the real daemon's stop wire: 404 for an unknown session, 200
        // with `{"stopped": bool}` — and the stop cancels the held turn,
        // releasing its stream the way the real cancellation ends it
        let controls_for_stop = controls.clone();
        let stop = post(move |Path(id): Path<Uuid>| {
            let sessions = sessions_for_stop.clone();
            let controls = controls_for_stop.clone();
            async move {
                // every attempt is logged before the outcome, so a test
                // counts exactly what the launcher tried
                controls
                    .calls
                    .lock()
                    .unwrap()
                    .push(format!("session-stop:{id}"));
                let known = sessions.lock().unwrap().contains_key(&id);
                if !known {
                    return (
                        axum::http::StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({ "error": "no such session" })),
                    )
                        .into_response();
                }
                let gate = controls.turn_gates.lock().unwrap().remove(&id);
                let stopped = if let Some(gate) = gate {
                    gate.notify_one();
                    true
                } else {
                    false
                };
                (
                    axum::http::StatusCode::OK,
                    axum::Json(serde_json::json!({ "stopped": stopped })),
                )
                    .into_response()
            }
        });

        let app = axum::Router::new()
            .route("/v0/sessions", create)
            .route("/v0/sessions/{id}/messages", messages)
            .route("/v0/sessions/{id}/stop", stop);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await?;
            Ok(())
        });
        Ok(StubHarness {
            base: format!("http://{addr}"),
            task,
        })
    }
}

/// How many destroy attempts one environment saw at the stub sandbox.
pub fn destroy_attempts(stack: &Stack, env_id: Uuid) -> usize {
    stack
        .stubs
        .destroys
        .lock()
        .unwrap()
        .iter()
        .filter(|id| **id == env_id)
        .count()
}

/// A launcher over the stack's store and stubs, built directly (no HTTP)
/// for the paths the daemon's own launcher cannot reach with a different
/// configuration — the reconciler and the token-less stop.
pub fn build_launcher(
    stack: &Stack,
    service_token: Option<String>,
) -> TestResult<aioverload_launcher::launch::Launcher> {
    build_launcher_with_artifacts(stack, service_token, None)
}

/// [`build_launcher`] with an explicit artifact sink — the artifact read
/// suite injects its hooked object store this way.
pub fn build_launcher_with_artifacts(
    stack: &Stack,
    service_token: Option<String>,
    artifacts: Option<aioverload_launcher::artifacts::Artifacts>,
) -> TestResult<aioverload_launcher::launch::Launcher> {
    let mut config = test_config(
        &stack.iam_base,
        &stack.nats_url,
        &stack.sandbox_base,
        &stack.harness_base,
        // unused by the pipeline paths under test: the store is passed
        // directly and no guard decision is made here
        "a2V5",
        "postgres://unused",
        None,
    );
    config.harness_api.service_token = service_token;
    let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)?;
    let iam_client = aioverload_launcher::IamClient::new(
        &stack.iam_base,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )?;
    Ok(aioverload_launcher::launch::Launcher::new(
        stack.store.clone(),
        iam_client,
        registry,
        std::sync::Arc::new(config),
        aioverload_launcher::launch::LauncherEvents::disabled(),
        artifacts,
    ))
}

/// One assembled router served on an ephemeral localhost port, the way
/// the daemons serve theirs.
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

/// Boots the REAL sandbox daemon in process: the true router over the
/// true guard, the Docker orchestrator as the attribute resolver — real
/// environments on the engine, real exec, real copies. The idempotence
/// store rides its own database (the HTTP face's exec/files/destroy are
/// journaled there).
async fn boot_real_sandbox(
    iam: &IamParts,
    datastores: &Datastores,
) -> TestResult<(
    ServedRouter,
    Option<tokio::task::JoinHandle<()>>,
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
)> {
    let bus = aioverload_events::EventBus::connect(datastores.service_bus_options()?).await?;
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
        idem_store.clone(),
    ));
    let served = serve_router(aioverload_sandbox::http::router(
        app_state,
        guard_state,
        false,
    ))
    .await?;
    // the sandbox's NATS command face over the same bus and store — the
    // launcher's NATS sandbox leg drives it (the HTTP router stays for the
    // streaming exec and the documented HTTP alternative)
    let replies = aioverload_sandbox::commands::ReplyPublisher::new(
        bus.clone(),
        aioverload_sandbox::guard::SERVICE,
    );
    let command_guard = Arc::new(aioverload_sandbox::commands::assemble_guard(
        aioverload_sandbox::guard::TokenVerifier::from_public_key(&iam.signing_public)?,
        aioverload_sandbox::guard::IamDelegationSource::new(&iam.iam_base, timeouts.0, timeouts.1)?,
        authorizer,
        Arc::new(aioverload_iam::audit::AuditPublisher::new(
            bus.clone(),
            aioverload_sandbox::guard::SERVICE,
        )),
        idem_store.clone(),
        orchestrator.clone(),
        replies,
        aioverload_sandbox::guard::SERVICE,
    ));
    let command_handler = Arc::new(aioverload_sandbox::commands::CommandHandler::new(
        idem_store.clone(),
        orchestrator,
    ));
    let command_task = aioverload_sandbox::commands::serve_durable(
        command_guard,
        command_handler,
        bus.clone(),
        aioverload_sandbox::commands::DEFAULT_STREAM,
        aioverload_sandbox::commands::DEFAULT_GROUP,
    )
    .await?;
    aioverload_events::outbox::ensure_events_stream(&bus, "SANDBOX_EVENTS", &["sandbox.v0.env.*"])
        .await?;
    let (sandbox_relay_stop, sandbox_relay_stopping) = tokio::sync::watch::channel(false);
    let sandbox_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            idem_store.clone(),
            bus,
            "launcher-itest-sandbox",
        )
        .with_poll_interval(Duration::from_millis(25)),
        sandbox_relay_stopping,
    );
    Ok((
        served,
        Some(command_task),
        sandbox_relay,
        sandbox_relay_stop,
    ))
}

/// The local model endpoint the integrated scenario points the harness
/// at: which base URL, which model profile id, which model name.
pub struct IntegratedModel {
    /// The fake OpenAI-compatible endpoint's base URL.
    pub base_url: String,
    /// The model profile id configured into the harness's model registry.
    pub profile_id: String,
    /// The model name the session names.
    pub model: String,
}

/// The environment variable the fake model profile reads its (dummy)
/// credential from: rig's openai dialect refuses to connect without a
/// key, and the harness's registry only reads keys from the environment.
pub const MODEL_KEY_ENV: &str = "LAUNCHER_ITEST_MODEL_KEY";

/// Boots the REAL harness daemon in process: the true session router
/// behind its FF1 guard, the committed tool catalog with the sandbox-backed
/// built-ins pointed at the real sandbox, the rig model registry with the
/// test's local model profile, and the rollout log on an on-disk store.
/// Returns the served router and the rollout log's directory.
async fn boot_real_harness(
    iam: &IamParts,
    datastores: &Datastores,
    sandbox_base: &str,
    model: &IntegratedModel,
) -> TestResult<(
    ServedRouter,
    std::path::PathBuf,
    aioverload_harness::session::SessionStore,
    Option<tokio::task::JoinHandle<()>>,
)> {
    // The fake endpoint authenticates nothing, but rig's openai dialect
    // demands a credential and the registry only reads one from the
    // environment. Safety: this test binary runs a single scenario test,
    // which calls this boot before any session connects and while no
    // other thread of this process reads the environment.
    unsafe { std::env::set_var(MODEL_KEY_ENV, "integrated-test-key") };

    let pool = aioverload_harness::session::connect(&datastores.harness_db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = aioverload_harness::session::SessionStore::new(pool);

    let bus = aioverload_events::EventBus::connect(datastores.service_bus_options()?).await?;
    let rollout_dir =
        std::env::temp_dir().join(format!("launcher-itest-rollout-{}", Uuid::now_v7()));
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

    // the adopted FF1 guard: fresh delegation reads, evaluate-on-behalf-of,
    // the session-ownership resolver over this service's own store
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
    // the harness's NATS command face (ADR-0013): the launcher's
    // own-harness leg drives it — the durable WorkQueue consumer over the
    // same operation layer, every instance sharing the one durable name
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
    Ok((served, rollout_dir, store, Some(command_task)))
}

/// Boots the whole REAL stack for `tests/integrated.rs`: the datastores
/// and the real iam (like [`boot_stack`]), then the real sandbox daemon
/// over the container engine, the real harness daemon behind its guard,
/// and the launcher — configured to tear environments down with the
/// admin-minted service token, its artifacts landing in the shared
/// in-memory store the returned stack exposes.
///
/// Every started container is pushed into `started` first, so a boot
/// failure lets the caller clean up. `transport` selects the launcher→
/// sandbox leg: HTTP (the preserved integrated test) or NATS (the
/// command-face leg proof). `harness_transport` selects the launcher→
/// harness leg: NATS (the primary, with the honest no-credential tool
/// limitation) or HTTP (the documented alternative, where the exec proof
/// really writes in the container).
pub async fn boot_integrated_stack(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
    model: &IntegratedModel,
    transport: aioverload_launcher::config::SandboxTransport,
    harness_transport: aioverload_launcher::config::HarnessTransport,
) -> TestResult<Stack> {
    boot_integrated_stack_with(
        docker,
        started,
        model,
        transport,
        harness_transport,
        None,
        false,
    )
    .await
}

/// The integrated stack with one last word on the launcher configuration
/// (the deployment suites pin the bridge image and the deployment-facing
/// coordinates): `tweak` runs after every standard customization, before
/// the launcher boots.
pub async fn boot_integrated_stack_with(
    docker: &bollard::Docker,
    started: &mut Vec<Container>,
    model: &IntegratedModel,
    transport: aioverload_launcher::config::SandboxTransport,
    harness_transport: aioverload_launcher::config::HarnessTransport,
    tweak: Option<&dyn Fn(&mut aioverload_launcher::config::LauncherConfig)>,
    operator: bool,
) -> TestResult<Stack> {
    let datastores = boot_datastores(
        docker,
        started,
        if operator {
            NatsBoot::Operator
        } else {
            NatsBoot::Plain
        },
    )
    .await?;
    let iam = boot_iam(&datastores).await?;
    let (sandbox, sandbox_command_task, sandbox_relay, sandbox_relay_stop) =
        boot_real_sandbox(&iam, &datastores).await?;
    let (harness, rollout_dir, harness_store, harness_command_task) =
        boot_real_harness(&iam, &datastores, &sandbox.base, model).await?;

    // --- the launcher over the same bus and the real services ---------
    let launcher_pool = aioverload_launcher::state::connect(&datastores.launcher_db_url).await?;
    aioverload_launcher::state::migrate(&launcher_pool).await?;
    let launcher_store = aioverload_launcher::state::Store::new(launcher_pool);
    let object_store = Arc::new(aioverload_shared::object_store::memory::InMemory::new());

    let mut launcher_config = test_config(
        &iam.iam_base,
        &datastores.nats_url,
        &sandbox.base,
        &harness.base,
        &iam.signing_public,
        &datastores.launcher_db_url,
        None,
    );
    // teardown and the boot reconciler destroy environments with the
    // launcher's own credential: a service token minted by the platform
    // admin (the env routes are owner-gated; org-admin reaches them)
    launcher_config.sandbox.service_token = Some(iam.admin.token.clone());
    launcher_config.sandbox.transport = transport;
    // the own-harness leg follows the caller's choice: NATS (the primary,
    // with the honest no-credential tool limitation) or HTTP (the
    // documented alternative, where the exec proof really writes)
    launcher_config.harness_api.transport = harness_transport;
    // the ours profile drives the real harness: the fake model profile,
    // its model, the exec tool that writes the proof — and the smallest
    // real environment (busybox, the same image the bootstrap uses)
    let ours = launcher_config
        .profiles
        .get_mut("ours")
        .expect("the ours profile");
    ours.provider_profile = Some(model.profile_id.clone());
    ours.model = Some(model.model.clone());
    ours.tools = vec!["exec".to_string()];
    ours.manifest.toolsets = vec!["shell".to_string()];
    if let Some(tweak) = tweak {
        tweak(&mut launcher_config);
    }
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
    aioverload_events::outbox::ensure_events_stream(
        &bus,
        "LAUNCHER_EVENTS",
        &["agent.v0.>", "run.v0.>"],
    )
    .await?;
    let (launcher_relay_stop, launcher_relay_stopping) = tokio::sync::watch::channel(false);
    let launcher_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            launcher_store.clone(),
            bus.clone(),
            "launcher-itest-worker",
        )
        .with_poll_interval(Duration::from_millis(25)),
        launcher_relay_stopping,
    );
    Ok(Stack {
        iam_base: iam.iam_base.clone(),
        admin: iam.admin,
        launcher_base,
        sandbox_base: sandbox.base,
        harness_base: harness.base,
        docker: docker.clone(),
        containers: std::mem::take(started),
        store: launcher_store,
        object_store,
        harness_store: Some(harness_store),
        rollout_dir: Some(rollout_dir),
        workspaces: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        stubs: StubControls::default(),
        iam_pool: iam.iam_pool,
        authority: iam.authority,
        nats_url: datastores.nats_url.clone(),
        bus,
        signing_public: iam.signing_public.clone(),
        launcher_db_url: datastores.launcher_db_url.clone(),
        daemon,
        command_task,
        sandbox_command_task,
        harness_command_task,
        sandbox_task: sandbox.task,
        harness_task: harness.task,
        iam_server: iam.iam_server,
        relay_tasks: vec![iam.iam_relay, sandbox_relay, launcher_relay],
        _relay_shutdowns: vec![iam.iam_relay_stop, sandbox_relay_stop, launcher_relay_stop],
    })
}

/// The command the fake model's tool call runs inside the environment:
/// the proof the copy-out assertion reads back.
pub const PROOF_COMMAND: &str = "echo proof > /workspace/proof.txt";
/// The fake model's final text answer.
pub const ANSWER_TEXT: &str = "the proof file is written";

/// The fake model's shared state: the recorded request bodies, the call
/// counter, and the gate holding the second answer until the test has
/// copied the proof out of the still-living environment.
pub struct FakeModelState {
    model: String,
    calls: std::sync::atomic::AtomicUsize,
    requests: std::sync::Mutex<Vec<Value>>,
    gate: tokio::sync::Notify,
}

/// The local OpenAI-compatible endpoint: speaks the Responses API (the
/// `openai` dialect's route) as streamed SSE — enough of the dialect for
/// the real rig streaming provider, no external model ever called.
pub struct FakeModel {
    /// The base URL.
    pub base: String,
    /// The server task.
    pub task: tokio::task::JoinHandle<()>,
    /// The shared state, for the assertions and the gate.
    pub state: Arc<FakeModelState>,
}

impl FakeModel {
    /// Boots the endpoint on an ephemeral port.
    pub async fn start(model: &str) -> TestResult<Self> {
        let state = Arc::new(FakeModelState {
            model: model.to_string(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            requests: std::sync::Mutex::new(Vec::new()),
            gate: tokio::sync::Notify::new(),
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

    /// Releases the gated second answer. `notify_one` stores a permit, so
    /// calling this before the harness's second request lands is safe.
    pub fn answer_the_text(&self) {
        self.state.gate.notify_one();
    }
}

/// One SSE frame per chunk, `data: [DONE]` at the end, small delays
/// between frames so the provider's incremental parsing really parses.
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
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/event-stream"),
        )],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Answers one Responses API request: the first call's output is a
/// `function_call` item asking for the `exec` tool (the session's tool
/// definitions ride the request — the harness built them from the
/// declared tools), every later call waits on the gate and answers the
/// final message.
async fn sse_response(state: &FakeModelState, body: &str) -> axum::response::Response {
    let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    state.requests.lock().expect("the requests").push(request);
    let call = state
        .calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let terminal = |output: Value| {
        json!({
            "type": "response.completed",
            "response": {
                "id": "resp_itest",
                "object": "response",
                "created_at": 1_700_000_000,
                "status": "completed",
                "model": state.model,
                "output": [output],
                "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
            },
        })
        .to_string()
    };
    let item_done = |output_index: usize, item: Value| {
        json!({
            "type": "response.output_item.done",
            "output_index": output_index,
            "item": item,
        })
        .to_string()
    };
    if call == 0 {
        // the tool-call round: ask for the exec that writes the proof
        let arguments = json!({ "cmd": ["sh", "-c", PROOF_COMMAND] }).to_string();
        let call = json!({
            "type": "function_call",
            "id": "fc_itest_1",
            "call_id": "call-itest-1",
            "name": "exec",
            "arguments": arguments,
        });
        sse_frames(vec![item_done(0, call.clone()), terminal(call)])
    } else {
        // the answering round: held until the test has copied the proof
        // out of the environment, which must still exist by then
        state.gate.notified().await;
        let message = json!({
            "type": "message",
            "id": "msg_itest_1",
            "role": "assistant",
            "status": "completed",
            "content": [{ "type": "output_text", "text": ANSWER_TEXT, "annotations": [] }],
        });
        sse_frames(vec![item_done(0, message.clone()), terminal(message)])
    }
}

/// Lists every engine resource of ONE environment still present — the
/// honest "the environment is gone" sweep over its containers, network
/// and volume (the env's id labels them all; the guarded read routes deny
/// fail-closed on the unknown resource long before its 404, so the
/// disappearance is asserted at the engine itself). Scoped to one env so
/// an unrelated run's resources are neither asserted nor touched.
pub async fn env_leftovers(docker: &bollard::Docker, env_id: Uuid) -> TestResult<Vec<String>> {
    let mut filters = std::collections::HashMap::new();
    filters.insert(
        "label",
        vec![format!(
            "{}={env_id}",
            aioverload_sandbox::isolation::LABEL_ENV
        )],
    );
    let mut leftovers = Vec::new();
    let options = bollard::query_parameters::ListContainersOptionsBuilder::default()
        .all(true)
        .filters(&filters)
        .build();
    for container in docker.list_containers(Some(options)).await? {
        leftovers.push(format!("container {:?}", container.names));
    }
    let options = bollard::query_parameters::ListNetworksOptionsBuilder::default()
        .filters(&filters)
        .build();
    for network in docker.list_networks(Some(options)).await? {
        leftovers.push(format!("network {:?}", network.name));
    }
    let options = bollard::query_parameters::ListVolumesOptionsBuilder::default()
        .filters(&filters)
        .build();
    let volumes = docker.list_volumes(Some(options)).await?;
    for volume in volumes.volumes.unwrap_or_default() {
        leftovers.push(format!("volume {:?}", volume.name));
    }
    Ok(leftovers)
}

/// Waits until the monitor's turn is parked on the stub harness's held
/// stream — the deterministic "the run is running" point.
pub async fn await_parked_turn(stack: &Stack, session_id: Uuid) {
    for _ in 0..100 {
        if stack
            .stubs
            .turn_gates
            .lock()
            .unwrap()
            .contains_key(&session_id)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the monitor never parked on the held turn of session {session_id}");
}

/// Reads iam's audit trail as the admin, filtered by kind (`allow`/`deny`)
/// — the command-face tests assert their decisions land on the platform's
/// single trail.
pub async fn audit_entries(stack: &Stack, kind: &str) -> TestResult<Vec<Value>> {
    let response = stack
        .client()
        .get(format!("{}/v0/audit?limit=500&kind={kind}", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let body: Value = response.json().await?;
    Ok(body["entries"].as_array().cloned().unwrap_or_default())
}
