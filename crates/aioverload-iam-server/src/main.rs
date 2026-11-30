//! The IAM service entrypoint: loads the layered configuration, installs
//! logging and observability, connects the store, runs migrations, bootstraps
//! the day-one admin, generates the Cedar contracts from the route
//! declarations, reloads the policy store and serves the API.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;
use uuid::Uuid;

use aioverload_iam_server::policy_gen;
use aioverload_iam_server::state::{AppState, Config, SERVICE_NAME, ServerAudit};

/// The CLI arguments of the IAM service: the shared flags plus this
/// service's own.
#[derive(Debug, Parser)]
pub struct Args {
    /// Generate the committed Cedar and OpenAPI contracts and exit (CI mode).
    #[arg(long)]
    write_contracts: bool,

    /// The shared platform flags.
    #[command(flatten)]
    pub common: CommonArgs,
}

/// Loads the layered configuration: file (from `--config`), `IAM_`-prefixed
/// environment, `--set` overrides.
fn load_config(args: &Args) -> SharedResult<Config> {
    aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
        file: args.common.config.as_deref(),
        env_prefix: "IAM_",
        overrides: &args.common.set,
    })
}

/// Builds the token authority: the configured stable key pair, or a fresh
/// ephemeral one with a loud warning (tokens die with the process).
fn token_authority(config: &Config) -> SharedResult<Arc<aioverload_iam::TokenAuthority>> {
    match (&config.token.signing_key, &config.token.signing_public_key) {
        (Some(secret), Some(public)) => {
            let authority = aioverload_iam::TokenAuthority::from_config(secret, public)?;
            Ok(Arc::new(authority))
        }
        (None, None) => {
            let authority = aioverload_iam::TokenAuthority::generate()?;
            let (secret, public) = authority.to_config();
            tracing::warn!(
                "no token signing key is configured; generated an ephemeral one. Set token.signing_key = \"{secret}\" and token.signing_public_key = \"{public}\" to keep tokens valid across restarts."
            );
            Ok(Arc::new(authority))
        }
        _ => {
            Err("token.signing_key and token.signing_public_key must be configured together".into())
        }
    }
}

/// Creates the day-one admin when no org-admin exists yet.
async fn bootstrap_admin(state: &AppState) -> SharedResult<()> {
    if state.store.has_org_admin().await? {
        return Ok(());
    }
    let password = &state.config.bootstrap.admin_password;
    let hash = state.hasher.hash(password)?;
    let id = Uuid::now_v7();
    state
        .store
        .create_principal(id, "human", "admin", false, Some(&hash), None)
        .await?;
    state
        .store
        .grant_roles(id, &["org-admin".to_string()])
        .await?;
    tracing::warn!(
        "no org-admin existed; created the human principal `admin` with the bootstrap password. Change it now in any real deployment."
    );
    Ok(())
}

/// Spawns the policy reload loop: the store re-reads its data on an interval,
/// so manual policy edits and role changes land without a release. A failed
/// reload keeps the last good snapshot (deny by default) and waits.
fn spawn_reload_loop(state: Arc<AppState>) {
    tokio::spawn(async move {
        let interval = std::time::Duration::from_secs(state.config.policy.reload_seconds.max(1));
        loop {
            tokio::time::sleep(interval).await;
            if let Err(error) = aioverload_iam_server::reload_policies(&state).await {
                tracing::warn!(error = %error, "the policy reload failed; serving the last good snapshot");
            }
        }
    });
}

/// Subscribes to the platform audit subjects and persists every published
/// audit event, whatever the emitting service — the store behind
/// `GET /v0/audit`.
fn spawn_audit_subscriber(state: Arc<AppState>) {
    let Some(publisher) = state.audit.publisher() else {
        tracing::info!("no NATS configured; the audit trail persists locally only");
        return;
    };
    let bus = publisher.bus().clone();
    let store = state.store.clone();
    tokio::spawn(async move {
        let filter = match aioverload_events::subject::SubjectFilter::new("iam.v0.audit.>") {
            Ok(filter) => filter,
            Err(error) => {
                tracing::error!(error = %error, "the audit subscription filter is invalid");
                return;
            }
        };
        let mut events = match bus.subscribe::<aioverload_iam::AuditEvent>(&filter).await {
            Ok(events) => events,
            Err(error) => {
                tracing::warn!(error = %error, "the audit subscription failed to start");
                return;
            }
        };
        tracing::info!("subscribed to iam.v0.audit.> to persist the platform audit trail");
        use futures::StreamExt;
        while let Some(received) = events.next().await {
            match received {
                Ok(received) => {
                    let event = received.envelope.payload;
                    if let Err(error) = store.insert_audit(&event).await {
                        tracing::warn!(
                            error = %error,
                            decision_id = %event.decision_id,
                            "an audit event could not be persisted"
                        );
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %error, "an audit event could not be parsed");
                }
            }
        }
    });
}

/// The main: config, migrations, bootstrap, contracts, policies, serve.
#[tokio::main]
async fn main() {
    let args = Args::parse();
    let exit = run(args).await;
    if let Err(error) = exit {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

/// The service, separated from `main` for one exit path.
async fn run(args: Args) -> SharedResult<()> {
    // Contracts mode: generate the committed contracts and exit.
    if args.write_contracts {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let contracts = aioverload_iam_server::openapi::contracts()?;
        let generated = policy_gen::generate(&contracts)?;
        policy_gen::write_contracts(&root, &generated)?;
        aioverload_iam_server::openapi::write_baseline(&root)?;
        println!("contracts written to contracts/");
        return Ok(());
    }

    let config = load_config(&args)?;
    let _guard = aioverload_shared::init(SERVICE_NAME, &args.common)?;

    tracing::info!(bind = %config.http.bind, "starting the IAM service");

    let pool = aioverload_iam_server::db::connect(&config.db.url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    // The audit publisher when NATS is configured.
    let publisher = match &config.nats.url {
        Some(url) => {
            let bus = aioverload_events::bus::EventBus::connect(url).await?;
            Some(aioverload_iam::audit::AuditPublisher::new(
                bus,
                SERVICE_NAME,
            ))
        }
        None => None,
    };

    let tokens = token_authority(&config)?;
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), publisher));
    let state = Arc::new(AppState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
    ));

    // Contracts → Cedar schema + baseline policies → Postgres → policy store.
    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;
    tracing::info!(
        policies = generated.policies.len(),
        "cedar policies generated from route contracts and loaded"
    );

    bootstrap_admin(&state).await?;
    spawn_reload_loop(state.clone());
    spawn_audit_subscriber(state.clone());

    let app = aioverload_iam_server::router(state.clone())?;
    let bind: std::net::SocketAddr = config_bind(&state.config)?
        .parse()
        .map_err(|_| "the configured bind address is not a valid socket address".to_string())?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", state.config.http.bind))?;

    tracing::info!(addr = %listener.local_addr()?, "the IAM API is serving");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .map_err(|e| format!("the HTTP server failed: {e}"))?;
    Ok(())
}

/// The bind address, validated once.
fn config_bind(config: &Config) -> SharedResult<&str> {
    if config.http.bind.trim().is_empty() {
        return Err("the configured bind address is empty".into());
    }
    Ok(&config.http.bind)
}
