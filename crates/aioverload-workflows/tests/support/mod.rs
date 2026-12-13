#![allow(dead_code)]

//! The integration-test stack: real Postgres and NATS in containers, the
//! iam server in process (migrations, Cedar policies, the bootstrap admin,
//! the real audit publisher and subscriber), the workflows service binary
//! as a killable subprocess, and the two terminal doubles — the connector
//! double and the launcher double — behind the *real* command guard with
//! real Postgres journals. The doubles are test doubles of the terminal
//! work only; everything around them (transport, guard, Cedar, proofs,
//! audit, journals) is the production-real platform.
//!
//! Proofs are credentials: no assertion ever prints one.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    BoxFuture, CommandBegin, CommandContract, CommandRegistry, CommandWho, IdempotencyStore,
};
use aioverload_events::command_guard::CommandGuard;
use aioverload_events::events::EventEnvelope;
use aioverload_events::stream::{ConsumerSpec, Retention, StreamSpec};
use aioverload_events::subject::{SubjectFilter, Version};
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::token::TokenAuthority;
use aioverload_shared::tracing;
use aioverload_workflows::commands::{
    CedarCommandAuthorizer, CommandAuditBridge, IamCommandDelegations, IamProofVerifier,
};
use aioverload_workflows::contracts::{
    ActionCommand, AgentRunCommand, EffectOutcome, EffectStatus,
};
use aioverload_workflows::ids;
use serde_json::{Value, json};
use sqlx::PgPool;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use tokio::time::sleep;
use uuid::Uuid;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The shared stack.
pub struct Stack {
    /// The Postgres container (kept alive).
    pub _postgres: ContainerAsync<GenericImage>,
    /// The NATS container.
    pub _nats: ContainerAsync<Nats>,
    /// The NATS URL.
    pub nats_url: String,
    /// The Postgres URL.
    pub db_url: String,
    /// The iam API base URL.
    pub iam_base: String,
    /// The org-admin token.
    pub admin_token: String,
    /// The platform token public key.
    pub public_key: String,
    /// The pool over the shared database.
    pub pool: PgPool,
    /// The bus.
    pub bus: EventBus,
    /// The connector double (its journal and control).
    pub connector: Arc<ConnectorDouble>,
    /// The launcher double.
    pub launcher: Arc<LauncherDouble>,
    /// The iam server task.
    pub _iam_server: tokio::task::JoinHandle<TestResult<()>>,
    /// The iam app state, for principal administration.
    pub iam_state: Arc<aioverload_iam_server::state::AppState>,
    /// The worker outbox relays (`iam_outbox` and `workflows_outbox`).
    relay_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Keeps the relays' shutdown channels open until the stack drops.
    _relay_shutdowns: Vec<tokio::sync::watch::Sender<bool>>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        for task in &self.relay_tasks {
            task.abort();
        }
    }
}

impl Stack {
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

    /// Creates a machine principal with an API key and returns its token.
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
}

/// Boots the whole stack (without the service binary — each test spawns it
/// with its own config).
pub async fn boot() -> TestResult<Stack> {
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
    let admin_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.get_host_port_ipv4(5432).await?
    );
    let nats_url = format!("nats://127.0.0.1:{}", nats.get_host_port_ipv4(4222).await?);

    // One database per service: iam's migrations and the service's both
    // number from 0001, so one `_sqlx_migrations` history cannot hold both
    // (the launcher's documented pattern). The service's database also
    // carries the engine's `dbos` schema and the doubles' journals.
    let admin_pool = sqlx::PgPool::connect(&admin_url).await?;
    sqlx::query("CREATE DATABASE iam")
        .execute(&admin_pool)
        .await?;
    sqlx::query("CREATE DATABASE workflows")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let base = admin_url.trim_end_matches("/postgres");
    let iam_db_url = format!("{base}/iam");
    let db_url = format!("{base}/workflows");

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
        // Unified-workspace adaptation (ADR-0024 Round C): iam-server's
        // AppState::new gained `operator: Option<Arc<OperatorState>>` after
        // the iam revision this suite was published against.
        None,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    let admin_password = "workflows-test-admin".to_string();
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
            "workflows-test-iam",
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

    // The doubles' journals and streams.
    let workflows_pool = sqlx::PgPool::connect(&db_url).await?;
    apply_double_schema(&workflows_pool).await?;
    aioverload_workflows::store::migrate(&workflows_pool).await?;
    let wf_bus = EventBus::connect(nats_url.as_str()).await?;
    aioverload_events::outbox::ensure_events_stream(
        &wf_bus,
        "WORKFLOWS_EVENTS",
        &[
            "workflows.v0.execution.started",
            "workflows.v0.execution.completed",
        ],
    )
    .await?;
    let (wf_relay_stop, wf_relay_stopping) = tokio::sync::watch::channel(false);
    let wf_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            aioverload_workflows::store::Store::new(
                workflows_pool.clone(),
                Duration::from_secs(30),
            ),
            wf_bus,
            "workflows-test-worker",
        )
        .with_poll_interval(Duration::from_millis(25)),
        wf_relay_stopping,
    );
    let connector = Arc::new(ConnectorDouble::new(workflows_pool.clone(), bus.clone()));
    let launcher = Arc::new(LauncherDouble::new(workflows_pool.clone(), bus.clone()));
    connector.spawn(&bus, &signing_public, &iam_base).await?;
    launcher.spawn(&bus, &signing_public, &iam_base).await?;

    Ok(Stack {
        _postgres: postgres,
        _nats: nats,
        nats_url,
        db_url,
        iam_base,
        admin_token,
        public_key: signing_public,
        pool: workflows_pool,
        bus,
        connector,
        launcher,
        _iam_server: iam_server,
        iam_state: state,
        relay_tasks: vec![iam_relay, wf_relay],
        _relay_shutdowns: vec![iam_relay_stop, wf_relay_stop],
    })
}

/// The doubles' journal tables — test artifacts, clearly named, never part
/// of the service's migrations.
async fn apply_double_schema(pool: &PgPool) -> TestResult<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS double_effects (
            step_execution_id UUID NOT NULL PRIMARY KEY,
            command_id UUID NOT NULL,
            payload JSONB NOT NULL,
            subject TEXT,
            executed_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS double_effect_executions (
            id BIGSERIAL PRIMARY KEY,
            step_execution_id UUID NOT NULL,
            command_id UUID NOT NULL,
            executed_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )",
    )
    .execute(pool)
    .await?;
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

/// The doubles' idempotence store over the shared `double_journal` table.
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

/// The connector names the double serves — one exact contract per connector
/// (ADR-0022 §6), mirroring the production per-connector streams/ACLs. A
/// test definition using another connector adds it here.
const DOUBLE_CONNECTORS: [&str; 10] = [
    "argocd",
    "ci",
    "confluence",
    "jira",
    "k8s",
    "ledger",
    "pagerduty",
    "slack",
    "smtp",
    "test",
];

/// The double's command contracts: the connectors' `action.invoke` (one per
/// served connector, the real segmented subject shape) and the launcher's
/// `run.create`.
fn double_contracts() -> Vec<CommandContract> {
    let mut contracts: Vec<CommandContract> = DOUBLE_CONNECTORS
        .iter()
        .map(|connector| CommandContract {
            domain: "workflows".to_string(),
            version: Version::V0,
            kind: "action".to_string(),
            connector: Some(connector.to_string()),
            verb: "invoke".to_string(),
            action: "workflows.action.invoke".to_string(),
            resource_kind: "ConnectorAction".to_string(),
            who: CommandWho::default(),
        })
        .collect();
    contracts.push(CommandContract {
        domain: "launcher".to_string(),
        version: Version::V0,
        kind: "run".to_string(),
        connector: None,
        verb: "create".to_string(),
        action: "launcher.agents.create".to_string(),
        resource_kind: "LauncherRun".to_string(),
        who: CommandWho::default(),
    });
    contracts
}

/// Assembles a double's guard over the real iam ports and its journal.
fn double_guard(
    public_key: &str,
    iam_base: &str,
    pool: PgPool,
    bus: EventBus,
    service: &str,
) -> TestResult<CommandGuard> {
    let generated = aioverload_iam::policy_gen::generate(&double_route_contracts())?;
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policies.reload(&generated.schema, &generated.policies)?;
    Ok(CommandGuard::new(
        CommandRegistry::new(double_contracts())?,
        Arc::new(IamProofVerifier::new(
            aioverload_iam::token::TokenVerifier::from_public_key(public_key)?,
        )),
        Arc::new(IamCommandDelegations::new(
            aioverload_workflows::guard::IamDelegationSource::new(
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

/// The iam route-contract shape of the doubles' command contracts.
fn double_route_contracts() -> Vec<aioverload_iam::guard::RouteContract> {
    double_contracts()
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
        .collect()
}

/// Test hooks the connector double honors — the harness parks a handler
/// mid-flight to make a kill land deterministically inside a step.
#[derive(Default)]
pub struct Control {
    /// When set, the next effect handler parks on this notify.
    park: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

impl Control {
    /// Arms the park latch.
    pub fn arm(&self) {
        *self
            .park
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Arc::new(tokio::sync::Notify::new()));
    }

    /// Releases a parked handler.
    pub fn release(&self) {
        if let Some(notify) = self
            .park
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }

    async fn maybe_park(&self) {
        let notify = self
            .park
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(notify) = notify {
            notify.notified().await;
        }
    }
}

/// The connector double: consumes `workflows.v0.action.*.cmd.invoke` behind
/// the real guard, executes the (journaled) effect and publishes the
/// correlated outcome. The terminal work is a double; the guard, the
/// journal and the dedup are production-real.
pub struct ConnectorDouble {
    /// The pool.
    pool: PgPool,
    /// The bus.
    bus: EventBus,
    /// The test control hooks.
    pub control: Arc<Control>,
    /// The serve tasks.
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl ConnectorDouble {
    /// A double over the pool and the bus.
    pub fn new(pool: PgPool, bus: EventBus) -> Self {
        ConnectorDouble {
            pool,
            bus,
            control: Arc::new(Control::default()),
            tasks: Mutex::new(Vec::new()),
        }
    }

    /// How many times the effect really ran for a step execution.
    pub async fn effect_runs(&self, step_execution_id: Uuid) -> TestResult<i64> {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM double_effect_executions WHERE step_execution_id = $1",
        )
        .bind(step_execution_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    /// The recorded effect payload for a step execution, when it ran.
    pub async fn effect_payload(&self, step_execution_id: Uuid) -> TestResult<Option<Value>> {
        let row: Option<(Value,)> =
            sqlx::query_as("SELECT payload FROM double_effects WHERE step_execution_id = $1")
                .bind(step_execution_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(payload,)| payload))
    }

    /// The exact subject the effect's command arrived on, when it ran — the
    /// segmented-routing proof.
    pub async fn effect_subject(&self, step_execution_id: Uuid) -> TestResult<Option<String>> {
        let row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT subject FROM double_effects WHERE step_execution_id = $1")
                .bind(step_execution_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|(subject,)| subject))
    }

    /// Spawns the double's serve loops.
    pub async fn spawn(&self, bus: &EventBus, public_key: &str, iam_base: &str) -> TestResult<()> {
        // the effects stream the service also ensures; the double publishes outcomes here
        bus.jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    aioverload_workflows::effects::EFFECTS_STREAM,
                    vec![SubjectFilter::new(
                        aioverload_workflows::effects::EFFECTS_SUBJECTS,
                    )?],
                )
                .with_retention(Retention::Limits),
            )
            .await?;
        bus.jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    "CONNECTOR_CMD",
                    vec![SubjectFilter::new("workflows.v0.action.*.*.cmd.invoke")?],
                )
                .with_retention(Retention::WorkQueue)
                .with_duplicate_window(Duration::from_millis(100)),
            )
            .await?;
        let guard = Arc::new(double_guard(
            public_key,
            iam_base,
            self.pool.clone(),
            bus.clone(),
            "connector-double",
        )?);
        let stream = bus.jetstream().get_stream("CONNECTOR_CMD").await?;
        let consumer = stream
            .durable_consumer(&ConsumerSpec::new(
                "connector-double",
                Some(SubjectFilter::new("workflows.v0.action.*.*.cmd.invoke")?),
            ))
            .await?;
        let pool = self.pool.clone();
        let bus = bus.clone();
        let control = self.control.clone();
        let task = tokio::spawn(async move {
            let handler =
                move |request: aioverload_events::command_guard::CommandRequest<ActionCommand>| {
                    let pool = pool.clone();
                    let bus = bus.clone();
                    let control = control.clone();
                    async move { handle_action(&pool, &bus, &control, request).await }
                };
            if let Err(error) = guard.serve_stream(&consumer, handler).await {
                tracing::error!(error = %error, "the connector double stopped");
            }
        });
        self.tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(task);
        Ok(())
    }
}

/// The connector double's effect handler.
async fn handle_action(
    pool: &PgPool,
    bus: &EventBus,
    control: &Control,
    request: aioverload_events::command_guard::CommandRequest<ActionCommand>,
) -> TestResult<EffectOutcome> {
    let command = &request.envelope.payload;
    sqlx::query(
        "INSERT INTO double_effect_executions (step_execution_id, command_id) VALUES ($1, $2)",
    )
    .bind(command.step_execution_id)
    .bind(request.command_id)
    .execute(pool)
    .await?;
    control.maybe_park().await;
    let result = json!({
        "effect": command.step_id,
        "action": command.action,
        "detail": format!("effect `{}` executed once", command.step_id),
    });
    sqlx::query(
        "INSERT INTO double_effects (step_execution_id, command_id, payload, subject)
         VALUES ($1, $2, $3, $4) ON CONFLICT (step_execution_id) DO NOTHING",
    )
    .bind(command.step_execution_id)
    .bind(request.command_id)
    .bind(serde_json::to_value(command)?)
    .bind(request.subject.to_string())
    .execute(pool)
    .await?;
    let outcome = EffectOutcome {
        status: EffectStatus::Success,
        result,
        error: None,
    };
    let parts = aioverload_events::command::parse_command_subject(&request.subject)
        .ok_or("the action subject parses")?;
    let connector = parts.connector.as_deref().unwrap_or("unknown");
    let subject = aioverload_events::subject::Subject::new(
        "workflows",
        Version::V0,
        format!(
            "action.{connector}.{}.evt.completed",
            command.step_execution_id
        ),
    )?;
    let mut envelope = EventEnvelope::new("connector-double", outcome.clone());
    envelope.id = ids::outcome_event_id(command.step_execution_id);
    envelope.correlation_id = Some(request.command_id);
    envelope.causation_id = Some(request.command_id);
    bus.jetstream()
        .publish_with_id(&subject, &envelope, &envelope.id.to_string())
        .await?;
    Ok(outcome)
}

/// The launcher double: consumes `launcher.v0.run.*.cmd.create` behind the
/// real guard, records the extended payload (the workflow references the
/// live launcher does not accept yet), replies on the correlated channel
/// and publishes the canonical `run.v0.completed`.
pub struct LauncherDouble {
    /// The pool.
    pool: PgPool,
    /// The bus.
    bus: EventBus,
    /// The test control hooks (held completions).
    pub control: Arc<Control>,
    /// The serve tasks.
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl LauncherDouble {
    /// A double over the pool and the bus.
    pub fn new(pool: PgPool, bus: EventBus) -> Self {
        LauncherDouble {
            pool,
            bus,
            control: Arc::new(Control::default()),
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
    pub async fn spawn(&self, bus: &EventBus, public_key: &str, iam_base: &str) -> TestResult<()> {
        bus.jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    "LAUNCHER_CMD",
                    vec![SubjectFilter::new("launcher.v0.run.*.cmd.create")?],
                )
                .with_retention(Retention::WorkQueue)
                .with_duplicate_window(Duration::from_millis(100)),
            )
            .await?;
        bus.jetstream()
            .get_or_create_stream(
                &StreamSpec::new(
                    "LAUNCHER_EVENTS",
                    vec![SubjectFilter::new("run.v0.completed")?],
                )
                .with_retention(Retention::Limits),
            )
            .await?;
        let guard = Arc::new(double_guard(
            public_key,
            iam_base,
            self.pool.clone(),
            bus.clone(),
            "launcher-double",
        )?);
        let stream = bus.jetstream().get_stream("LAUNCHER_CMD").await?;
        let consumer = stream
            .durable_consumer(&ConsumerSpec::new(
                "launcher-double",
                Some(SubjectFilter::new("launcher.v0.run.*.cmd.create")?),
            ))
            .await?;
        let pool = self.pool.clone();
        let bus = bus.clone();
        let control = self.control.clone();
        let task = tokio::spawn(async move {
            let handler = move |request: aioverload_events::command_guard::CommandRequest<
                AgentRunCommand,
            >| {
                let pool = pool.clone();
                let bus = bus.clone();
                let control = control.clone();
                async move { handle_run(&pool, &bus, &control, request).await }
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
/// publishes the completion — unless the control parks it (the
/// terminal-failure proofs hold the completion so the agent step times
/// out).
async fn handle_run(
    pool: &PgPool,
    bus: &EventBus,
    control: &Control,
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
    // the correlated reply on the launcher's reply channel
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
    control.maybe_park().await;
    // the canonical completion event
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

// ---------------------------------------------------------------------------
// The workflows module under test: composed in process over the real
// bootstrap, killed and restarted by the scenarios (abort semantics: DBOS
// stops immediately, leaving PENDING workflows for the next boot to recover).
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

/// The composed workflows module (DBOS executor, durable NATS consumer and
/// guarded HTTP face).
pub struct ServiceProc {
    engine: Option<aioverload_workflows::engine::Engine>,
    command_task: Option<tokio::task::JoinHandle<()>>,
    http_task: tokio::task::JoinHandle<()>,
    /// The base URL of its HTTP face.
    pub base: String,
    /// The captured log buffer, for failure diagnostics.
    stderr: Arc<Mutex<String>>,
}

impl ServiceProc {
    /// Boots the module against the stack and waits for its health probe.
    pub async fn spawn(stack: &Stack, service_token: &str) -> TestResult<Self> {
        // the connector/launcher doubles serve no HTTP run face, so the
        // agent step's reconciliation reads a dead URL and the bounded
        // event wait carries the completion — the real reconciliation is
        // proven in the launcher's workflow_acceptance suite
        Self::spawn_with_launcher(stack, service_token, "http://127.0.0.1:1").await
    }

    /// Boots the module with an explicit launcher read URL — the generic
    /// capability suites point it at the launcher read stub so the agent
    /// step's reconciliation and text capture read a real HTTP face.
    pub async fn spawn_with_launcher(
        stack: &Stack,
        service_token: &str,
        launcher_url: &str,
    ) -> TestResult<Self> {
        use aioverload_workflows::bootstrap::WorkflowsModule;
        use aioverload_workflows::config::WorkflowsConfig;

        let mut config = WorkflowsConfig::default();
        config.db.url = stack.db_url.clone();
        config.events.nats_url = Some(stack.nats_url.clone());
        config.guard.iam_url = stack.iam_base.clone();
        config.guard.token_public_key = stack.public_key.clone();
        config.iam.service_token = Some(service_token.to_string());
        config.launcher.url = launcher_url.to_string();
        config.guard.iam_connect_timeout_ms = 10_000;
        config.guard.iam_timeout_ms = 15_000;

        let stderr = install_log_capture();
        let (module, engine) = WorkflowsModule::assemble_worker(config).await?;
        let ops = module.ops(engine.clone());
        let router = module.router(ops.clone(), false, ops.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let http_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let command_task = module.start_command_consumer(ops).await?;
        let service = ServiceProc {
            engine: Some(engine),
            command_task,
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
                .get(format!("{}/v0/definitions", self.base))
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

    /// The captured logs, for diagnostics.
    pub fn logs(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Kills the module immediately — no graceful HTTP drain, no DBOS
    /// workflow-completion wait: in-flight workflows stay `PENDING` for the
    /// next boot's executor to recover from their last checkpoint.
    pub async fn kill(&mut self) {
        self.http_task.abort();
        if let Some(task) = self.command_task.take() {
            task.abort();
        }
        if let Some(engine) = self.engine.take() {
            engine.shutdown().await;
        }
    }
}

impl Drop for ServiceProc {
    fn drop(&mut self) {
        self.http_task.abort();
        if let Some(task) = self.command_task.take() {
            task.abort();
        }
        if let Some(engine) = self.engine.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move { engine.shutdown().await });
        }
    }
}

// ---------------------------------------------------------------------------
// A small authenticated client for the service's HTTP face.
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
            .await?
            .error_for_status()
            .map_err(|e| format!("the POST {path} failed: {e}"))?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    /// POST expecting an error status; returns (status, body).
    pub async fn post_err(
        &self,
        path: &str,
        body: &Value,
    ) -> TestResult<(reqwest::StatusCode, Value)> {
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

    /// GET without a token; returns the status.
    pub async fn get_unauthenticated(&self, path: &str) -> TestResult<reqwest::StatusCode> {
        let response = self.http.get(format!("{}{path}", self.base)).send().await?;
        Ok(response.status())
    }
}

/// Publishes a definition through the HTTP face.
pub async fn publish_definition(
    api: &Api,
    definition: &aioverload_workflows::definition::WorkflowDefinition,
) -> TestResult<Value> {
    let (_, body) = api
        .post("/v0/definitions", &json!({ "definition": definition }))
        .await?;
    Ok(body)
}

/// Starts an execution through the HTTP face.
pub async fn start_execution(
    api: &Api,
    name: &str,
    version: u32,
    execution_id: Option<&str>,
    input: Value,
    job_id: Option<Uuid>,
) -> TestResult<Value> {
    let mut body = json!({ "name": name, "version": version, "input": input });
    if let Some(execution_id) = execution_id {
        body["execution_id"] = json!(execution_id);
    }
    if let Some(job_id) = job_id {
        body["job_id"] = json!(job_id);
    }
    let (_, body) = api.post("/v0/executions", &body).await?;
    Ok(body)
}

/// Polls the execution view until the public status matches (F5: the
/// public vocabulary — `completed`/`failed`/`rejected`/`timed_out`/
/// `cancelled` terminal, `running` non-terminal — never an engine token).
pub async fn wait_status(api: &Api, execution_id: &str, expected: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = api.get(&format!("/v0/executions/{execution_id}")).await?;
        if status.is_success() && body["status"].as_str() == Some(expected) {
            return Ok(body);
        }
        if attempt > 150 {
            return Err(format!(
                "the execution `{execution_id}` never reached `{expected}`: {body}"
            )
            .into());
        }
        sleep(Duration::from_millis(200)).await;
    }
}

// ---------------------------------------------------------------------------
// A guarded NATS command client for the service's command face: mints a
// proof with the caller's token, subscribes to the correlated reply channel
// before publishing, and matches the reply by command id.
// ---------------------------------------------------------------------------

/// Publishes a command on the service's NATS face and awaits its correlated
/// reply. Returns the reply's `outcome` (`{"Ok": …}` or `{"Err": …}`).
pub async fn nats_command(
    stack: &Stack,
    caller_token: &str,
    kind: &str,
    resource_id: &str,
    verb: &str,
    payload: Value,
) -> TestResult<Value> {
    let subject = aioverload_events::command::command_subject(
        "workflows",
        Version::V0,
        kind,
        resource_id,
        verb,
    )?;
    let envelope = EventEnvelope::new("test-client", payload);
    let command_id = envelope.id;
    let reply_subject = format!("workflows.v0.{kind}.{resource_id}.evt.reply");
    let mut replies = stack.bus.client().subscribe(reply_subject).await?;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{}/v0/command-proofs", stack.iam_base))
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
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;
    let reply = tokio::time::timeout(Duration::from_secs(15), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| "the command reply timed out".to_string())?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply_envelope: EventEnvelope<Value> = serde_json::from_slice(&reply.payload)?;
    let reply = &reply_envelope.payload;
    if reply["command_id"].as_str() != Some(command_id.to_string().as_str()) {
        return Err(format!(
            "the reply correlates to {} but the command was {command_id}",
            reply["command_id"]
        )
        .into());
    }
    Ok(reply["outcome"].clone())
}

// ---------------------------------------------------------------------------
// The generic capability suites: a stub of the launcher's HTTP read face.
// ---------------------------------------------------------------------------

/// A stub of the launcher's HTTP read face: serves `GET /v0/agents/{id}` (a
/// terminal run record) and `GET /v0/agents/{id}/output` (a canned event
/// stream), so the agent step's reconciliation and text capture read a real
/// HTTP face while the launcher double serves the NATS create. The canned
/// text is per-stub — `None` serves an output stream with no assistant text
/// (the text-less terminal run).
pub struct LauncherReadStub {
    /// The base URL.
    pub base: String,
    /// The serve task.
    _task: tokio::task::JoinHandle<()>,
}

impl LauncherReadStub {
    /// Spawns the stub: every run reads `succeeded` with `text` as the last
    /// assistant message.
    pub async fn spawn(text: Option<String>) -> TestResult<Self> {
        Self::spawn_with_run(
            text,
            serde_json::json!({ "status": "succeeded", "exit_code": 0 }),
        )
        .await
    }

    /// Spawns the stub serving a custom run record at `GET /v0/agents/{id}`
    /// — the change-set artifact proofs shape the record's `artifacts`.
    pub async fn spawn_with_run(text: Option<String>, run: Value) -> TestResult<Self> {
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let router = axum::Router::new()
            .route(
                "/v0/agents/{id}",
                axum::routing::get(move |Path(_id): Path<String>| {
                    let run = run.clone();
                    async move { axum::Json(run) }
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
