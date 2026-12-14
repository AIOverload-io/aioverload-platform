//! The shared boot harness of the bridge integration tests: real NATS and
//! Postgres containers, the real iam in-process, caller helpers that mint
//! proofs through iam's own `POST /v0/command-proofs`, a fake D1 agent
//! speaking the wire protocol, and a panic-safe cleanup guard.
//!
//! Everything boots through bollard directly — the org's precedent (the
//! sandbox's full-stack tests) — and every container name carries the
//! test's run id, so the guard removes exactly what the test created.

// each test binary compiles this module separately and uses a different
// subset of it
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::command::{BoxFuture, ProofMinter};
use aioverload_events::subject::Subject;
use aioverload_events::{EventBus, SharedResult};
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The Postgres image the org's suites use.
pub const POSTGRES_IMAGE: &str = "postgres:16-alpine";
/// The NATS image the org's suites use.
pub const NATS_IMAGE: &str = "nats:2.12.4";

/// One started container.
pub struct Container {
    /// The container name, for cleanup.
    pub name: String,
    /// The published localhost port.
    pub port: String,
}

/// Panic-safe cleanup: the explicit teardown and a panic take one path —
/// this Drop removes the containers the test created, by exact name.
pub struct Cleanup {
    /// The engine client.
    docker: bollard::Docker,
    /// The container names to remove.
    containers: Vec<String>,
}

impl Cleanup {
    /// A guard over the engine, holding nothing yet.
    pub fn new(docker: bollard::Docker) -> Self {
        Cleanup {
            docker,
            containers: Vec::new(),
        }
    }

    /// Registers a container for cleanup.
    pub fn track(&mut self, name: &str) {
        self.containers.push(name.to_string());
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.containers.is_empty() {
            return;
        }
        let docker = self.docker.clone();
        let names = std::mem::take(&mut self.containers);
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
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the cleanup thread failed");
        }
    }
}

/// Starts one image with one published container port and an optional
/// command override (the NATS server needs `-js` for JetStream; the ACL
/// suites pass their rendered config).
pub async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> TestResult<Container> {
    let options = bollard::query_parameters::CreateContainerOptionsBuilder::default()
        .name(name)
        .build();
    let config = bollard::models::ContainerCreateBody {
        image: Some(image.into()),
        env: Some(env),
        cmd: (!cmd.is_empty()).then_some(cmd),
        host_config: Some(bollard::models::HostConfig {
            port_bindings: Some(
                std::iter::once((
                    container_port.to_string(),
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
                .map_err(|e| format!("creating the {image} container failed: {e}"))?;
        }
        Err(error) => {
            return Err(format!("creating the {image} container failed: {error}").into());
        }
    }
    docker.start_container(name, None).await?;
    let inspect = docker.inspect_container(name, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .ok_or_else(|| format!("the {image} container has no published port"))?;
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// Starts a plain JetStream NATS and returns its localhost URL, once the
/// server answers its INFO banner (the docker-proxy window is retried).
pub async fn start_nats(docker: &bollard::Docker, name: &str) -> TestResult<Container> {
    let container = start_container(
        docker,
        name,
        NATS_IMAGE,
        "4222/tcp",
        vec![],
        vec!["-js".into()],
    )
    .await?;
    wait_nats_ready(&format!("127.0.0.1:{}", container.port)).await?;
    Ok(container)
}

/// Waits until the NATS server at `addr` answers its INFO banner — the
/// bounded readiness wait for the docker-proxy window: the published port
/// can accept and close before the server binds, so a connection error, an
/// empty banner or an EOF is retried (~40 × 250 ms), never a fixed sleep.
/// Every `EventBus::connect` in the suites rides a `start_nats` /
/// `start_acl_nats` that already waited, so the connect never sees the
/// window.
pub async fn wait_nats_ready(addr: &str) -> TestResult<()> {
    let mut last = String::new();
    for _ in 0..40 {
        match nats_info_banner(addr).await {
            Ok(()) => return Ok(()),
            Err(reason) => {
                last = reason;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
    Err(format!("the NATS server at {addr} never became ready: {last}").into())
}

/// Starts an operator-mode NATS (ADR-0021): the rendered server config and
/// the resolver-seed account JWTs upload into the scratch image before
/// start (no shell in it — the tar pattern), the client port published for
/// the in-process probes. `resolver_dir` is the config's resolver directory;
/// each `(account_public_key, account_jwt)` pair lands in it as
/// `<public_key>.jwt`, exactly the full-resolver layout.
pub async fn start_operator_nats(
    docker: &bollard::Docker,
    name: &str,
    config: &str,
    resolver_dir: &str,
    resolver_seed_jwts: &[(String, String)],
) -> TestResult<Container> {
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(NATS_IMAGE)
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling {NATS_IMAGE} failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some(NATS_IMAGE.into()),
                cmd: Some(vec!["--config".into(), "/nats.conf".into()]),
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
    docker.start_container(name, None).await?;
    let inspect = docker.inspect_container(name, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get("4222/tcp").cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .ok_or("the operator NATS container has no published port")?;
    wait_nats_ready(&format!("127.0.0.1:{port}")).await?;
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// One readiness attempt: dial, read the first line, expect the INFO
/// banner the server sends before any auth.
async fn nats_info_banner(addr: &str) -> Result<(), String> {
    use tokio::io::AsyncBufReadExt;
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("the connection failed: {e}"))?;
    let (read, _write) = stream.into_split();
    let mut reader = tokio::io::BufReader::new(read);
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
    match read {
        Ok(Ok(0)) => Err("the server closed before the INFO banner".to_string()),
        Ok(Ok(_)) if line.starts_with("INFO") => Ok(()),
        Ok(Ok(_)) => Err(format!("no INFO banner: {}", line.trim())),
        Ok(Err(e)) => Err(format!("reading the banner failed: {e}")),
        Err(_) => Err("the INFO banner never arrived".to_string()),
    }
}

/// A principal's exchanged token.
#[derive(Clone)]
pub struct Token {
    /// The bearer token.
    pub token: String,
    /// The principal id.
    pub principal_id: Uuid,
}

/// The real iam in-process, with its Postgres schema and an org-admin.
pub struct Iam {
    /// The iam API base URL.
    pub base: String,
    /// The org-admin password — a fresh admin token is exchanged per setup
    /// call, so a short token TTL (the renewal tests boot iam with a
    /// two-second one) never expires the setup credentials mid-boot.
    admin_password: String,
    /// iam's public token key (b64), for composing guards and verifiers.
    pub signing_public: String,
    /// The iam database URL.
    pub db_url: String,
    /// The serving task.
    pub task: tokio::task::JoinHandle<Result<(), String>>,
}

impl Iam {
    /// Exchanges a fresh org-admin token — setup calls never ride a cached
    /// token that a short TTL could have expired.
    pub async fn admin_token(&self) -> TestResult<Token> {
        exchange_password(&self.base, "admin", &self.admin_password).await
    }
}

/// Boots the real iam in-process against a fresh database on the given
/// Postgres port, with its audit subscriber on the given bus — the sandbox
/// command suite's composition. `nats_auth` presents a user/password
/// credential when the bus enforces ACLs (the audit publisher's bus is
/// also the audit subscriber's, so one credential covers both).
pub async fn boot_iam(
    nats_url: &str,
    nats_auth: Option<(&str, &str)>,
    pg_port: &str,
    run: &str,
) -> TestResult<Iam> {
    boot_iam_with_token_ttl(nats_url, nats_auth, pg_port, run, 900).await
}

/// The same boot with a custom token ttl — the renewal proofs use a short
/// one so the half-life renewal is observable in seconds.
pub async fn boot_iam_with_token_ttl(
    nats_url: &str,
    nats_auth: Option<(&str, &str)>,
    pg_port: &str,
    run: &str,
    token_ttl_seconds: u64,
) -> TestResult<Iam> {
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, SERVICE_NAME, ServerAudit};

    let db_root = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");
    let iam_db = format!("iam_bridge_{run}");
    // create the database — the container's published port accepts
    // connections before Postgres is ready (the initdb restart window),
    // so the root connect retries with the sandbox suite's budget
    let pool = {
        let mut last = String::new();
        let mut root_pool = None;
        for _ in 0..60 {
            match sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(&db_root)
                .await
            {
                Ok(pool) => {
                    root_pool = Some(pool);
                    break;
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
        root_pool.ok_or_else(|| format!("Postgres never accepted a connection: {last}"))?
    };
    sqlx_create_db(&pool, &iam_db).await?;
    pool.close().await;
    let iam_db_url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/{iam_db}");
    let pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match aioverload_iam_server::db::connect(&iam_db_url).await {
                Ok(pool) => break pool,
                Err(_) if attempt < 60 => tokio::time::sleep(Duration::from_millis(500)).await,
                Err(e) => {
                    return Err(format!("connecting to the iam database failed: {e}").into());
                }
            }
        }
    };
    aioverload_iam_server::db::migrate(&pool).await?;
    let iam_store = aioverload_iam_server::db::Store::new(pool);
    let authority = aioverload_iam::TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();
    let mut config = Config::default();
    config.db.url = iam_db_url.clone();
    config.token.ttl_seconds = token_ttl_seconds;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 100;
    config.nats.url = Some(nats_url.to_string());
    config.validate()?;
    let mut audit_bus_options = aioverload_events::BusOptions::new(nats_url.to_string());
    if let Some((user, password)) = nats_auth {
        audit_bus_options =
            audit_bus_options.with_user_and_password(user.to_string(), password.to_string());
    }
    let publisher = aioverload_iam::audit::AuditPublisher::new(
        EventBus::connect(audit_bus_options).await?,
        SERVICE_NAME,
    );
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let iam_audit = Arc::new(ServerAudit::new(iam_store.clone(), Some(publisher)));
    let state = Arc::new(IamState::new(
        config,
        iam_store.pool().clone(),
        Arc::new(authority),
        policies,
        iam_audit,
        // legacy mode: the deployment-credential routes answer honestly
        // unconfigured — the bridge's renewal tests drive a contract-honoring
        // fake, and the real operator-mode iam is the launcher slice's stack
        None,
    ));
    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;
    let admin_password = format!("bridge-test-admin-{run}");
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
    let iam_router = aioverload_iam_server::router(state.clone(), false)?;
    let iam_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let iam_addr = iam_listener.local_addr()?;
    let task = tokio::spawn(async move {
        axum::serve(
            iam_listener,
            iam_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the iam server failed: {e}"))
    });
    let base = format!("http://{iam_addr}");
    // wait for iam to serve
    let http = reqwest::Client::new();
    let mut attempt = 0;
    loop {
        attempt += 1;
        match http.get(format!("{base}/v0/principals")).send().await {
            Ok(_) => break,
            Err(_) if attempt < 50 => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(e) => return Err(format!("the iam server never served: {e}").into()),
        }
    }
    Ok(Iam {
        base,
        admin_password,
        signing_public,
        db_url: iam_db_url,
        task,
    })
}

/// Creates one database through the root pool (the sandbox suite's
/// pattern: a plain CREATE DATABASE statement; the name is a
/// test-generated identifier, audited safe).
async fn sqlx_create_db(pool: &sqlx::PgPool, name: &str) -> TestResult<()> {
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(pool)
        .await?;
    Ok(())
}

/// Exchanges a username/password for a token.
pub async fn exchange_password(base: &str, username: &str, password: &str) -> TestResult<Token> {
    let response = reqwest::Client::new()
        .post(format!("{base}/v0/tokens/exchange"))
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

/// The admin creates a plain human principal with a password and scopes,
/// then exchanges its token.
pub async fn create_principal(
    iam: &Iam,
    name: &str,
    password: &str,
    scopes: &[&str],
) -> TestResult<Token> {
    let response = reqwest::Client::new()
        .post(format!("{}/v0/principals", iam.base))
        .bearer_auth(iam.admin_token().await?.token)
        .json(&json!({
            "kind": "human",
            "name": name,
            "password": password,
            "roles": [],
            "scopes": scopes,
        }))
        .send()
        .await?;
    if response.status() != 201 {
        return Err(format!("creating `{name}` failed: {}", response.text().await?).into());
    }
    exchange_password(&iam.base, name, password).await
}

/// A delegation minted through `POST /v0/delegations` — the chained token
/// the compatible real-time tests use (it carries `on_behalf_of` today).
pub struct Delegation {
    /// The agent principal.
    pub agent_id: Uuid,
    /// The delegation record.
    pub delegation_id: Uuid,
    /// The agent's token, carrying the on-behalf-of chain.
    pub token: String,
    /// The delegated scopes.
    pub scopes: Vec<String>,
}

/// The owner creates a delegation (the route is self-resource: the caller
/// is always the delegator). A fresh owner token is exchanged for the
/// call, so a short token TTL never expires the setup credentials.
pub async fn create_delegation(
    iam: &Iam,
    owner_name: &str,
    owner_password: &str,
    agent_name: &str,
    scopes: &[&str],
) -> TestResult<Delegation> {
    let owner = exchange_password(&iam.base, owner_name, owner_password).await?;
    let response = reqwest::Client::new()
        .post(format!("{}/v0/delegations", iam.base))
        .bearer_auth(&owner.token)
        .json(&json!({
            "agent_name": agent_name,
            "scopes": scopes,
        }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if !status.is_success() {
        return Err(format!("the delegation failed: {status} {body}").into());
    }
    Ok(Delegation {
        agent_id: body["agent_id"].as_str().expect("the agent id").parse()?,
        delegation_id: body["delegation_id"]
            .as_str()
            .expect("the delegation id")
            .parse()?,
        token: body["token"].as_str().expect("the token").to_string(),
        scopes: body["scopes"]
            .as_array()
            .expect("the scopes")
            .iter()
            .map(|scope| scope.as_str().expect("a scope").to_string())
            .collect(),
    })
}

/// The admin creates an API key for a principal — the deployment's root
/// renewal credential (ADR-0019 §4).
pub async fn create_api_key(iam: &Iam, principal_id: Uuid, name: &str) -> TestResult<String> {
    let response = reqwest::Client::new()
        .post(format!("{}/v0/api-keys", iam.base))
        .bearer_auth(iam.admin_token().await?.token)
        .json(&json!({ "principal_id": principal_id, "name": name }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if !status.is_success() {
        return Err(format!("the api key creation failed: {status} {body}").into());
    }
    Ok(body["plaintext"]
        .as_str()
        .expect("the api key plaintext")
        .to_string())
}

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
pub struct IamMinter {
    /// The HTTP client.
    pub http: reqwest::Client,
    /// The iam API base URL.
    pub iam_base: String,
    /// The publisher's bearer token.
    pub token: String,
}

impl IamMinter {
    /// A minter for one publisher token.
    pub fn new(iam_base: &str, token: &str) -> Self {
        IamMinter {
            http: reqwest::Client::new(),
            iam_base: iam_base.to_string(),
            token: token.to_string(),
        }
    }
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
                .post(format!("{}/v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("minting the proof failed: {e}"))?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// Publishes one command durably and returns its command id.
pub async fn publish_command(
    bus: &EventBus,
    minter: &IamMinter,
    subject: &Subject,
    payload: Value,
) -> TestResult<Uuid> {
    let envelope = aioverload_events::EventEnvelope::new("bridge-tests", payload);
    let command_id = envelope.id;
    bus.publish_command(subject, &envelope, minter).await?;
    Ok(command_id)
}

/// Subscribes a subject filter and yields the parsed envelopes — a
/// `'static` stream over the raw async-nats subscriber (the typed
/// `EventBus::subscribe` borrows its filter under Rust 2024 capture
/// rules; the test helpers need owned streams). The connection is flushed
/// before the stream is returned, so the subscription is registered
/// server-side before the caller acts on it (the one-shot status events
/// cannot race it).
pub async fn subscribe_envelopes(
    bus: &EventBus,
    filter: &str,
) -> TestResult<
    impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>>
    + Send
    + Unpin
    + use<>,
> {
    let subscriber = bus.client().subscribe(filter.to_string()).await?;
    // the flush orders the SUB ahead of whatever the caller does next: a
    // one-shot event published right after (the bridge's `agent_connected`
    // status is published exactly once) cannot race the subscription's
    // server-side registration
    bus.client()
        .flush()
        .await
        .map_err(|e| format!("the subscription flush failed: {e}"))?;
    Ok(subscriber.map(|message| {
        serde_json::from_slice::<aioverload_events::EventEnvelope<Value>>(&message.payload)
            .map_err(|e| format!("an envelope on `{}` does not parse: {e}", message.subject).into())
    }))
}

/// Waits for one status value on the deployment's `BRIDGE_EVT` stream
/// (limits retention): a fresh durable consumer replays from the
/// beginning, so a one-shot status — the bridge's `agent_connected` is
/// published exactly once — cannot be missed however the publish/consume
/// timing falls under load. This is the race-proof read: the core
/// subscription (even flushed) only covers events published after its
/// server-side registration, while the durable replays what is already
/// persisted. The stream must exist (the bridge or the test ensures it).
pub async fn wait_status_durable(
    bus: &EventBus,
    evt_stream: &str,
    deployment_id: Uuid,
    expected: &str,
    timeout: Duration,
) -> TestResult<()> {
    wait_status_durable_nth(bus, evt_stream, deployment_id, expected, 1, timeout).await
}

/// The same read, matching the `n`-th occurrence of the expected status —
/// a replaying durable sees every occurrence, so a test waiting for a
/// re-connection's status names which one it means.
pub async fn wait_status_durable_nth(
    bus: &EventBus,
    evt_stream: &str,
    deployment_id: Uuid,
    expected: &str,
    n: usize,
    timeout: Duration,
) -> TestResult<()> {
    let stream = bus.jetstream().get_stream(evt_stream).await?;
    let filter = aioverload_events::subject::SubjectFilter::new(format!(
        "bridge.v0.deployment.{deployment_id}.evt.status"
    ))?;
    let consumer = stream
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            format!("status-{expected}-{n}-{}", Uuid::now_v7().simple()),
            Some(filter),
        ))
        .await?;
    let mut messages = consumer.messages::<Value>().await?;
    let wait = tokio::time::timeout(timeout, async {
        let mut seen = 0usize;
        while let Some(message) = messages.next().await {
            let message = message.map_err(|e| format!("{e}"))?;
            let matched = message.envelope.payload["status"] == expected;
            message.ack().await?;
            if matched {
                seen += 1;
                if seen == n {
                    return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
                }
            }
        }
        Err("the status stream closed".into())
    })
    .await;
    match wait {
        Ok(result) => result,
        Err(_) => Err(format!("the `{expected}` status never arrived").into()),
    }
}

/// Subscribes (and flushes) the deployment's core-NATS reply channel before
/// the caller publishes or answers a frame: core NATS only delivers to
/// subscriptions registered at publish time, so subscribing after the
/// trigger races a fast reply.
pub async fn subscribe_replies(
    bus: &EventBus,
    deployment_id: Uuid,
) -> TestResult<
    impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>>
    + Send
    + Unpin
    + use<>,
> {
    subscribe_envelopes(
        bus,
        &format!("bridge.v0.deployment.{deployment_id}.evt.reply"),
    )
    .await
}

/// Awaits the correlated reply of one command on an already-open reply
/// subscription, bounded; returns the reply payload (`{command_id, outcome}`).
pub async fn await_reply(
    replies: &mut (
             impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>> + Unpin
         ),
    command_id: Uuid,
    timeout: Duration,
) -> TestResult<Value> {
    let wait = tokio::time::timeout(timeout, async {
        while let Some(received) = replies.next().await {
            let received = received?;
            if received.correlation_id == Some(command_id) {
                return Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(received.payload);
            }
        }
        Err("the reply channel closed".into())
    })
    .await;
    match wait {
        Ok(reply) => reply,
        Err(_) => Err(format!("no reply for command {command_id} within {timeout:?}").into()),
    }
}

/// Subscribes the deployment's output channel; returns the stream.
pub async fn subscribe_outputs(
    bus: &EventBus,
    deployment_id: Uuid,
) -> TestResult<
    impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>>
    + Send
    + Unpin
    + use<>,
> {
    subscribe_envelopes(
        bus,
        &format!("bridge.v0.deployment.{deployment_id}.evt.output"),
    )
    .await
}

/// A fake D1 agent: a TCP client speaking the wire protocol.
pub struct FakeAgent {
    /// The write half.
    writer: tokio::net::tcp::OwnedWriteHalf,
    /// The read half, buffered.
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
}

impl FakeAgent {
    /// Connects and presents a valid hello.
    pub async fn connect(addr: &str, deployment_id: Uuid, alias: &str) -> TestResult<Self> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let (read, write) = stream.into_split();
        let mut agent = FakeAgent {
            writer: write,
            reader: tokio::io::BufReader::new(read),
        };
        agent
            .send(&aioverload_bridge::wire::Frame::Hello {
                protocol: aioverload_bridge::wire::PROTOCOL_VERSION,
                deployment_id,
                agent: alias.to_string(),
            })
            .await?;
        Ok(agent)
    }

    /// Connects raw, without the hello (handshake tests drive the frames
    /// themselves).
    pub async fn connect_raw(addr: &str) -> TestResult<Self> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let (read, write) = stream.into_split();
        Ok(FakeAgent {
            writer: write,
            reader: tokio::io::BufReader::new(read),
        })
    }

    /// Sends one frame.
    pub async fn send(&mut self, frame: &aioverload_bridge::wire::Frame) -> TestResult<()> {
        use tokio::io::AsyncWriteExt;
        self.writer.write_all(frame.encode()?.as_bytes()).await?;
        Ok(())
    }

    /// Reads one frame, bounded.
    pub async fn recv(&mut self, timeout: Duration) -> TestResult<aioverload_bridge::wire::Frame> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read = tokio::time::timeout(timeout, self.reader.read_line(&mut line)).await;
        match read {
            Ok(Ok(0)) => Err("the bridge closed the connection".into()),
            Ok(Ok(_)) => Ok(aioverload_bridge::wire::Frame::decode(&line)?),
            Ok(Err(e)) => Err(format!("reading a frame failed: {e}").into()),
            Err(_) => Err(format!("no frame within {timeout:?}").into()),
        }
    }

    /// Asserts the connection is closed by the bridge (an optional error
    /// frame first, then EOF).
    pub async fn assert_closed(&mut self) -> TestResult<()> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read =
            tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line)).await;
        match read {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(_)) => {
                // an error frame may precede the close
                let mut rest = String::new();
                let read =
                    tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut rest))
                        .await;
                match read {
                    Ok(Ok(0)) => Ok(()),
                    other => Err(format!(
                        "the connection stayed open after an error frame: {other:?}"
                    )
                    .into()),
                }
            }
            Ok(Err(e)) => Err(format!("reading the close failed: {e}").into()),
            Err(_) => Err("the bridge never closed the connection".into()),
        }
    }
}

/// Waits until a condition holds, bounded — the org's bounded-condition
/// pattern instead of fixed sleeps.
pub async fn wait_for(
    what: &str,
    timeout: Duration,
    mut condition: impl FnMut() -> bool,
) -> TestResult<()> {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("{what} did not hold within {timeout:?}").into())
}

/// A running in-process bridge, for the face and isolation tests.
pub struct BridgeHandle {
    /// The agent-facing listener address (D1).
    pub agent_addr: String,
    /// The serving tasks.
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The deployment events handle.
    pub events: aioverload_bridge::face::BridgeEvents,
}

impl BridgeHandle {
    /// Aborts every serving task (the bridge goes down) — the Drop does
    /// the same, so this is the explicit, readable form.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The test composition of one D1 bridge, mirroring the daemon's `run`:
/// the same guard assembly, the same relay, the same durable face — over
/// the test's bus and iam. The listener binds an ephemeral localhost port.
/// `nats_auth` presents the bridge's scoped user/password credential when
/// the bus enforces ACLs.
#[allow(clippy::too_many_arguments)]
pub async fn boot_bridge_d1(
    nats_url: &str,
    nats_auth: Option<(&str, &str)>,
    iam: &Iam,
    deployment_id: Uuid,
    owner_id: Uuid,
    stream: &str,
    evt_stream: &str,
    durable: &str,
    ensure_streams: bool,
) -> TestResult<BridgeHandle> {
    use aioverload_bridge::face;
    use aioverload_bridge::relay;

    let mut bus_options =
        aioverload_events::BusOptions::new(nats_url.to_string()).with_name(face::SERVICE);
    if let Some((user, password)) = nats_auth {
        bus_options = bus_options.with_user_and_password(user.to_string(), password.to_string());
    }
    let bus = EventBus::connect(bus_options).await?;
    let (schema, policies) = face::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let verifier = aioverload_iam::token::TokenVerifier::from_public_key(&iam.signing_public)?;
    let delegations = face::IamCommandDelegations::new(
        &iam.base,
        Duration::from_millis(2000),
        Duration::from_millis(5000),
    )?;
    let events = face::BridgeEvents::new(bus.clone(), deployment_id, face::SERVICE);
    let dedup = face::RepublishingIdempotency::new(face::MemoryIdempotency::new(), events.clone());
    let guard = Arc::new(
        aioverload_events::command_guard::CommandGuard::new(
            face::registry()?,
            Arc::new(face::IamProofVerifier::new(verifier)),
            Arc::new(delegations),
            Arc::new(face::CedarCommandAuthorizer::new(authorizer)),
            Arc::new(face::CommandAuditBridge::new(
                aioverload_iam::audit::AuditPublisher::new(bus.clone(), face::SERVICE),
                face::SERVICE,
            )),
            Arc::new(dedup),
            face::SERVICE,
        )
        .with_owners(Some(Arc::new(face::ConfigOwners::new(
            deployment_id,
            owner_id,
        )))),
    );
    let relay = relay::AgentRelay::new(
        deployment_id,
        "agent".to_string(),
        events.clone(),
        Duration::from_millis(1500),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let agent_addr = listener.local_addr()?.to_string();
    let listener = relay.listen_on(listener);
    let handler = Arc::new(face::BridgeHandler::new(
        relay::Relay::D1(relay),
        events.clone(),
    ));
    let serve = face::serve_durable(
        guard,
        handler,
        bus.clone(),
        stream,
        evt_stream,
        durable,
        deployment_id,
        ensure_streams,
    )
    .await?;
    Ok(BridgeHandle {
        agent_addr,
        tasks: vec![listener, serve],
        events,
    })
}
