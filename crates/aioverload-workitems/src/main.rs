//! The workitems daemon: loads layered configuration, logging and
//! observability through [`aioverload_shared`], then serves the dual face,
//! the record-proposal action consumer and the reconciler.
//!
//! Startup order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing subscriber;
//! 2. the layered configuration loads and validates;
//! 3. the OpenAPI contract check runs — the daemon refuses to serve when any
//!    route misses its action/resource contract;
//! 4. the own-state store connects and migrates;
//! 5. the event bus connects;
//! 6. the platform guard arms;
//! 7. the operation layer assembles (the start client, the delegation
//!    introspection);
//! 8. the HTTP face, the NATS command face, the record-proposal action
//!    consumer and the reconciler serve.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_workitems::commands;
use aioverload_workitems::config::WorkitemsConfig;
use aioverload_workitems::events::Events;
use aioverload_workitems::guard;
use aioverload_workitems::http::AppState;
use aioverload_workitems::ops::Ops;
use aioverload_workitems::reconcile::{ExecutionReader, Reconciler, spawn as spawn_reconciler};
use aioverload_workitems::start::StartClient;
use aioverload_workitems::store::Store;
use aioverload_workitems::{SERVICE, action, openapi};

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
    let _guard = match aioverload_shared::init(SERVICE, &args.common) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("failed to initialize telemetry: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = run(args).await {
        tracing::error!(error = %e, "the workitems daemon failed to start");
        eprintln!("the workitems daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = WorkitemsConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;
    openapi::check()?;

    let store =
        Store::connect_and_migrate(&config.db.url, std::time::Duration::from_secs(45)).await?;
    tracing::info!("the workitems store is migrated and ready");

    let nats_url = config.events.nats_url.clone().ok_or(
        "the guard requires the event bus (events.nats_url): the audit trail is not optional",
    )?;
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name(SERVICE),
    )
    .await
    .map_err(|e| format!("failed to connect to NATS at {nats_url}: {e}"))?;
    let events = Events::connected(bus.clone());

    // the platform guard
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
    let owners = Arc::new(commands::WorkitemsOwners::new(store.clone()));
    let guard_state = Arc::new(
        guard::GuardState::new(
            openapi::contracts()?,
            verifier.clone(),
            principals,
            delegations,
            authorizer.clone(),
            audit.clone(),
            guard::public_routes(),
        )
        .attributes(Some(owners.clone())),
    );
    tracing::info!(iam = %config.guard.iam_url, "the platform guard is armed");

    // the operation layer
    let service_token = config
        .iam
        .service_token
        .clone()
        .ok_or("iam.service_token is required")?;
    let minter = Arc::new(commands::IamProofMinter::new(
        &config.guard.iam_url,
        service_token.clone(),
    )?);
    let ops = Ops::new(
        store.clone(),
        events.clone(),
        audit.clone(),
        guard::IamDelegationSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?,
        StartClient::new(bus.clone(), minter, service_token.clone()),
        (
            config.story_workflow.name.clone(),
            config.story_workflow.version,
        ),
        (
            config.implementation_workflow.name.clone(),
            config.implementation_workflow.version,
        ),
    );

    // the NATS command face
    let command_guard = Arc::new(commands::assemble_guard(
        guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
        command_delegations,
        authorizer.clone(),
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), SERVICE),
        store.clone(),
        commands::ReplyPublisher::new(bus.clone(), SERVICE),
        SERVICE,
    ));
    let command_handler = Arc::new(commands::CommandHandler::new(
        ops.clone(),
        store.clone(),
        commands::ReplyPublisher::new(bus.clone(), SERVICE),
    ));
    let command_task = commands::serve_durable(command_guard, command_handler, bus.clone()).await?;
    tracing::info!("serving the NATS command face");

    // the record-proposal action consumer
    let action_guard = Arc::new(action::assemble_guard(
        guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
        guard::IamDelegationSource::new(&config.guard.iam_url, read_timeouts.0, read_timeouts.1)?,
        authorizer.clone(),
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), SERVICE),
        store.clone(),
        bus.clone(),
        SERVICE,
    ));
    let action_handler = Arc::new(action::ActionHandler::new(
        ops.clone(),
        store.clone(),
        bus.clone(),
    ));
    let action_task = action::serve(action_guard, action_handler, bus.clone()).await?;
    tracing::info!(
        stream = action::ACTION_STREAM,
        "serving the record-proposal action face"
    );

    // the reconciler
    let reconciler = Arc::new(Reconciler::new(
        ops.clone(),
        StartClient::new(
            bus.clone(),
            Arc::new(commands::IamProofMinter::new(
                &config.guard.iam_url,
                service_token.clone(),
            )?),
            service_token.clone(),
        ),
        ExecutionReader::new(&config.workflows.url, service_token.clone()),
        (
            config.story_workflow.name.clone(),
            config.story_workflow.version,
        ),
        (
            config.implementation_workflow.name.clone(),
            config.implementation_workflow.version,
        ),
    ));
    let reconcile_task = spawn_reconciler(
        reconciler,
        std::time::Duration::from_secs(config.reconcile.interval_secs),
    );

    // the HTTP face
    let state = Arc::new(AppState { ops });
    let router = aioverload_workitems::http::router(state, guard_state);
    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the workitems API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("the workitems API server failed: {e}"))?;

    command_task.abort();
    action_task.abort();
    reconcile_task.abort();
    Ok(())
}

/// Resolves when the process receives Ctrl-C (or SIGTERM).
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
