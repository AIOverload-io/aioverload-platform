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
        // contracts/ moved into the sibling iam crate with the flatten (ADR-0024 Round B)
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../aioverload-iam");
        let contracts = aioverload_iam_server::openapi::contracts()?;
        let generated = policy_gen::generate(&contracts)?;
        policy_gen::write_contracts(&root, &generated)?;
        aioverload_iam_server::openapi::write_baseline(&root)?;
        println!("contracts written to contracts/");
        return Ok(());
    }

    let config = load_config(&args)?;
    // Fail fast: a broken configuration must never reach the request path.
    config.validate()?;
    let _guard = aioverload_shared::init(SERVICE_NAME, &args.common)?;

    tracing::info!(bind = %config.http.bind, "starting the IAM service");

    let pool = aioverload_iam_server::db::connect(&config.db.url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    // The audit publisher when NATS is configured. The config's validated
    // options carry the static bus identity when one is configured
    // (`nats.user`/`nats.password`).
    let publisher = match &config.nats.url {
        Some(_) => {
            let bus =
                aioverload_events::bus::EventBus::connect(config.nats.bus_options(SERVICE_NAME)?)
                    .await?;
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
    // The operator custody is validated config: build it at boot, never on
    // the request path (ADR-0021).
    let operator = config
        .operator
        .as_ref()
        .map(|operator| operator.build().map(Arc::new))
        .transpose()?;
    if operator.is_some() {
        tracing::info!("operator mode: per-deployment credentials are live");
    }
    let state = Arc::new(AppState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
        operator,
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
    aioverload_iam_server::spawn_audit_subscriber(state.clone());
    // the audit retention loop (ADR-0027 §7): optional, disabled by
    // default — with the default config nothing spawns and no row is ever
    // deleted; the first pass runs only after one full interval
    aioverload_iam_server::audit_retention::spawn_loop(
        state.store.clone(),
        state.config.audit_retention,
    );
    if state.config.audit_retention.enabled && state.config.audit_retention.interval_secs > 0 {
        tracing::info!("the audit retention loop is armed (opt-in, ADR-0027)");
    }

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
    // the daemon serves with its own `axum::serve`: the shared one adds a
    // second-signal force stop this daemon does not use, so the drain is
    // announced right here — it had none before, and a stop must not be silent
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the HTTP server failed: {e}"))?;
    tracing::info!("the server stopped");
    Ok(())
}

/// The bind address, validated once.
fn config_bind(config: &Config) -> SharedResult<&str> {
    if config.http.bind.trim().is_empty() {
        return Err("the configured bind address is empty".into());
    }
    Ok(&config.http.bind)
}
