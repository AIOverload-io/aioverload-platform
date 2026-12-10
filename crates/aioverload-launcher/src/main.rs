//! The launcher daemon: loads the layered configuration, logging and
//! observability through [`aioverload_shared`], then serves the launch
//! API.
//!
//! Startup order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing
//!    subscriber (this binary is the only place in the crate allowed to);
//! 2. the layered configuration loads (defaults <- file <- env <- `--set`)
//!    and the harness catalog assembles — committed entries plus configured
//!    extras, data all the way;
//! 3. the OpenAPI contract check runs — the daemon refuses to serve when
//!    any route misses its action/resource contract;
//! 4. Postgres connects and the migrations run: run state is the source
//!    of truth the pipeline resumes from;
//! 5. the boot reconciler closes runs left non-terminal by a previous
//!    launcher process;
//! 6. the event backbone connects: lifecycle events and the guard's audit
//!    trail both travel on it;
//! 7. the platform guard arms: tokens verify against iam's public key,
//!    fresh principals and delegation records are read from the iam API
//!    with the caller's own token (the chain verification), Cedar decides
//!    against the committed baseline, and the launcher's own attribute
//!    resolver feeds the owner-gated routes (ADR-0012);
//! 8. the API serves on the in-router `/v0` routes (the sibling pattern)
//!    — the OpenAPI document at `/openapi.json` — with the shared graceful
//!    shutdown signal on Ctrl-C.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_launcher::config::{HarnessRegistry, LauncherConfig};
use aioverload_launcher::guard;
use aioverload_launcher::http::AppState;
use aioverload_launcher::launch::{IamClient, Launcher, LauncherEvents};
use aioverload_launcher::openapi;
use aioverload_launcher::state::Store;

/// The service name traces and events carry.
const SERVICE: &str = "launcher-service";

/// The daemon's command line: the shared flags.
#[derive(Debug, Parser)]
struct Args {
    /// All the shared flags: `--config`, `--log-level`, `--log-format`,
    /// `--otlp-endpoint`, `--set`.
    #[command(flatten)]
    common: CommonArgs,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    // the daemon installs the one global subscriber; the library never does
    let _guard = match aioverload_shared::init(SERVICE, &args.common) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("failed to initialize telemetry: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = run(args).await {
        tracing::error!(error = %e, "the launcher daemon failed to start");
        eprintln!("the launcher daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = LauncherConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;
    let config = Arc::new(config);

    // the harness registry as data: the committed catalog plus extras
    let registry = HarnessRegistry::assemble(&config.catalog)?;

    // every route must declare its action/resource contract before serving
    openapi::check()?;

    // the run-state store: the source of truth the pipeline resumes from
    let pool = aioverload_launcher::state::connect(&config.db.url).await?;
    aioverload_launcher::state::migrate(&pool).await?;
    let store = Store::new(pool);

    // The event bus is mandatory: lifecycle events and the guard's audit
    // trail both travel on it, and iam's subscriber persists this
    // service's audit events into the platform's queryable trail. The
    // config's validated options carry the static bus identity when one is
    // configured (`events.nats_user`/`events.nats_password`).
    let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;

    // run artifacts: the object store when configured, off otherwise —
    // the retention policy ([retention], disabled by default) rides the
    // sink so new uploads compute their expiry from it (ADR-0027 §2)
    let artifacts = aioverload_launcher::artifacts::Artifacts::from_config(
        &config.artifacts,
        &config.retention,
    )?;
    if artifacts.is_none() {
        tracing::warn!(
            "artifacts.s3 is unset: run logs and event logs are not uploaded — configure the object store to keep them"
        );
    }

    // The real guard: this service's contracts in iam's types, the
    // committed Cedar baseline, the platform's public token key, fresh
    // principals and delegation records read from iam with the caller's
    // own token (the chain verification), and this service's own
    // attribute resolver feeding the owner-gated routes (ADR-0012).
    let (schema, policies) = guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let command_authorizer = authorizer.clone();
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
    );
    let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
    let read_timeouts = (
        Duration::from_millis(config.iam.connect_timeout_ms),
        Duration::from_millis(config.iam.timeout_ms),
    );
    let principals =
        guard::IamPrincipalSource::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
    let delegations =
        guard::IamDelegationSource::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
    tracing::info!(
        iam = %config.iam.url,
        token_public_key = verifier.public_key_b64(),
        "the platform guard is armed"
    );
    let guard_state = Arc::new(
        guard::GuardState::new(
            openapi::contracts()?,
            verifier,
            principals,
            delegations,
            authorizer,
            audit,
            guard::public_routes(),
        )
        // the launcher owns its runs' data: LauncherRun attributes resolve
        // from its own store, at decision time
        .attributes(Some(Arc::new(guard::RunAttributeResolver::new(
            store.clone(),
        )))),
    );

    // the pipeline over everything above
    let iam_client = IamClient::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
    let launcher = Launcher::new(
        store.clone(),
        iam_client,
        registry,
        config.clone(),
        LauncherEvents::connected(bus.clone()),
        artifacts.clone(),
    );

    // the boot reconciler: close what a previous launcher process left
    // dangling — its harnesses died with its exec streams
    let closed = launcher.reconcile().await?;
    if closed > 0 {
        tracing::info!(
            runs = closed,
            "the boot reconciler closed dangling runs left by a previous launcher process"
        );
    }

    // The NATS command face (ADR-0013): the same guard discipline on the
    // bus — proofs verify against iam's public key, delegation chains
    // introspect over iam's API, Cedar decides on the committed baseline,
    // decisions audit on the bus, and the R3A store arbitrates idempotence
    // for both faces. The handler drives the very same launcher pipeline.
    let command_task = if config.commands.enabled {
        let command_guard = Arc::new(aioverload_launcher::commands::assemble_guard(
            guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
            guard::IamDelegationSource::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?,
            command_authorizer,
            aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
            store.clone(),
            aioverload_launcher::commands::ReplyPublisher::new(bus.clone(), guard::SERVICE),
            guard::SERVICE,
        ));
        let handler = Arc::new(aioverload_launcher::commands::CommandHandler::new(
            launcher.clone(),
            config.sandbox.service_token.clone(),
            aioverload_launcher::commands::ReplyPublisher::new(bus.clone(), guard::SERVICE),
        ));
        // async-first (ADR-0013): the daemon serves the durable WorkQueue
        // face; the core request-reply face exists for deployments that
        // keep the command subjects out of every stream (see serve_core)
        let durable = aioverload_launcher::commands::serve_durable(
            command_guard,
            handler,
            bus.clone(),
            &config.commands.stream,
            &config.commands.durable,
        )
        .await?;
        tracing::info!(
            stream = %config.commands.stream,
            durable = %config.commands.durable,
            "serving the NATS command face"
        );
        Some(durable)
    } else {
        None
    };

    let state = Arc::new(AppState { launcher });
    let router = aioverload_launcher::http::router(state, guard_state);

    // the retention loops (ADR-0027 §4/§6): destructive, disabled by
    // default — with the default config nothing spawns and nothing is
    // ever deleted; the first pass runs only after one full interval
    let retention_loops = aioverload_launcher::retention::RetentionLoops::start(
        store.clone(),
        artifacts,
        config.retention,
        config.events_retention,
    );
    if retention_loops.is_active() {
        tracing::info!(
            retention = config.retention.enabled,
            events_retention = config.events_retention.enabled,
            "the retention loops are armed (opt-in, ADR-0027)"
        );
    }

    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the launch API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    // the launcher serves with its own `axum::serve`: the shared one adds a
    // second-signal force stop this daemon does not use, so the drain is
    // announced right here, on the shared server's terms
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the launch API server failed: {e}"))?;
    tracing::info!("the server stopped");

    // stop the retention loops between sweeps, never mid-delete
    retention_loops.shutdown().await;

    // stop the command face: an interrupted command stays reserved until
    // its lease and is then reconciled honestly by the store — aborting
    // the serve loop is the documented stop
    if let Some(task) = command_task {
        task.abort();
    }
    Ok(())
}
