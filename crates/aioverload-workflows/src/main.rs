//! The workflows daemon: loads layered configuration, logging and
//! observability through [`aioverload_shared`], then serves the dual face.
//!
//! Startup order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing subscriber;
//! 2. the layered configuration loads and validates;
//! 3. the OpenAPI contract check runs — the daemon refuses to serve when any
//!    route misses its action/resource contract;
//! 4. the own-state store connects and migrates;
//! 5. the event bus connects (lifecycle events, audit, commands, effects);
//! 6. the platform guard arms: tokens verify against iam's public key,
//!    fresh principals are read from the iam API with the caller's own
//!    token, and Cedar decides against the committed baseline;
//! 7. the engine boots: the interpreter registers and DBOS launches
//!    (migrating its system schema and recovering abandoned executions);
//! 8. the effect streams are ensured, the NATS command face serves, and the
//!    HTTP API serves with graceful shutdown on Ctrl-C.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_workflows::SERVICE;
use aioverload_workflows::commands;
use aioverload_workflows::config::WorkflowsConfig;
use aioverload_workflows::engine::{Engine, EngineConfig};
use aioverload_workflows::events::Events;
use aioverload_workflows::guard;
use aioverload_workflows::http::AppState;
use aioverload_workflows::interpreter::InterpreterDeps;
use aioverload_workflows::openapi;
use aioverload_workflows::ops::Ops;
use aioverload_workflows::store::Store;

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
        tracing::error!(error = %e, "the workflows daemon failed to start");
        eprintln!("the workflows daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = WorkflowsConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;

    // every route must declare its action/resource contract before serving
    openapi::check()?;

    // The own-state store: definitions, the execution projection, approval
    // tasks and the command journal are durable or they are nothing.
    let store =
        Store::connect_and_migrate(&config.db.url, std::time::Duration::from_secs(30)).await?;
    tracing::info!("the workflows store is migrated and ready");

    // The event bus is mandatory: lifecycle events, the guard's audit trail,
    // the command face and the effect commands all travel on it.
    let nats_url = config.events.nats_url.clone().ok_or(
        "the guard requires the event bus (events.nats_url): the audit trail is not optional",
    )?;
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name(SERVICE),
    )
    .await
    .map_err(|e| format!("failed to connect to NATS at {nats_url}: {e}"))?;
    let events = Events::connected(bus.clone());

    // The real guard: this service's contracts in iam's types, the committed
    // Cedar baseline, the platform's public token key, and fresh principals
    // read from iam with the caller's own token.
    let (schema, policies) = guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), SERVICE),
    );
    let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
    let read_timeouts = (
        std::time::Duration::from_millis(config.guard.iam_connect_timeout_ms),
        std::time::Duration::from_millis(config.guard.iam_timeout_ms),
    );
    let principals =
        guard::IamPrincipalSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?;
    let delegations =
        guard::IamDelegationSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?;
    let command_delegations =
        guard::IamDelegationSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?;
    let owners = Arc::new(commands::WorkflowOwners::new(store.clone()));
    let guard_state = Arc::new(
        guard::GuardState::new(
            openapi::contracts()?,
            verifier.clone(),
            principals,
            delegations,
            authorizer.clone(),
            audit,
            guard::public_routes(),
        )
        .attributes(Some(owners.clone())),
    );
    tracing::info!(iam = %config.guard.iam_url, "the platform guard is armed");

    // The engine: the service's own credential mints the effect proofs.
    let service_token = config
        .iam
        .service_token
        .clone()
        .ok_or("iam.service_token is required")?;
    let minter = Arc::new(commands::IamProofMinter::new(
        &config.guard.iam_url,
        service_token.clone(),
    )?);
    let deps = Arc::new(InterpreterDeps {
        bus: bus.clone(),
        minter,
        launcher: aioverload_workflows::effects::LauncherReader::new(
            &config.launcher.url,
            service_token.clone(),
        ),
    });
    let engine = Engine::boot(
        &EngineConfig {
            app_name: config.engine.app_name.clone(),
            app_version: config.engine.app_version.clone(),
            database_url: config.db.url.clone(),
        },
        deps.clone(),
    )
    .await?;
    tracing::info!(
        app_version = %config.engine.app_version,
        "the engine is launched and the interpreter is registered"
    );

    // The effect outcome stream is the service's own; the launcher owns its
    // command and events streams (the agent step reads them).
    bus.jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(
                aioverload_workflows::effects::EFFECTS_STREAM,
                vec![aioverload_events::subject::SubjectFilter::new(
                    aioverload_workflows::effects::EFFECTS_SUBJECTS,
                )?],
            )
            .with_retention(aioverload_events::stream::Retention::Limits),
        )
        .await?;

    // The NATS command face (ADR-0013): the same guard discipline on the
    // bus, the command journal arbitrating idempotence.
    let ops = Ops::new(store.clone(), engine, events.clone(), deps);
    let command_task = if config.commands.enabled {
        let command_guard = Arc::new(commands::assemble_guard(
            guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
            command_delegations,
            authorizer.clone(),
            aioverload_iam::audit::AuditPublisher::new(bus.clone(), SERVICE),
            store.clone(),
            commands::ReplyPublisher::new(bus.clone(), SERVICE),
            SERVICE,
        ));
        let handler = Arc::new(commands::CommandHandler::new(
            ops.clone(),
            store.clone(),
            commands::ReplyPublisher::new(bus.clone(), SERVICE),
        ));
        let durable = commands::serve_durable(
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

    let state = Arc::new(AppState { ops, store });
    let router = aioverload_workflows::http::router(state, guard_state);

    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the workflows API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("the workflows API server failed: {e}"))?;

    // stop the command face: an interrupted command stays reserved until
    // its lease and is then reconciled honestly by the journal
    if let Some(command_task) = command_task {
        command_task.abort();
    }
    Ok(())
}

/// Resolves when the process receives Ctrl-C (or SIGTERM): the API drains
/// in-flight requests.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "SIGTERM cannot be trapped; waiting for Ctrl-C only");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
