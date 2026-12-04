//! The github-connector daemon (ADR-0022, ADR-0023): the first vendor
//! connector. Boot order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing subscriber;
//! 2. the layered configuration loads and validates (prefix
//!    `GITHUB_CONNECTOR_`);
//! 3. the committed ConnectorManifest validates;
//! 4. the store connects and migrates (the delivery ledger and the command
//!    journal);
//! 5. the event bus connects (commands, outcomes, audit);
//! 6. the guard arms over the committed Cedar baseline and the connector
//!    journal;
//! 7. the action consumer serves (durable, `ack_wait` 60 s over the 30 s
//!    hold);
//! 8. the public webhook ingress serves with graceful shutdown on Ctrl-C.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_connectors::consumer::{self, Timing};
use aioverload_connectors::github::client::{GithubClient, warn_if_insecure_api_base};
use aioverload_connectors::github::config::GithubConnectorConfig;
use aioverload_connectors::github::trigger::TriggerState;
use aioverload_connectors::github::{comment, contracts, manifest};
use aioverload_connectors::guard::IamProofMinter;
use aioverload_connectors::start::StartClient;
use aioverload_connectors::store::ConnectorStore;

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
    let _guard = match aioverload_shared::init(aioverload_connectors::github::SERVICE, &args.common)
    {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("failed to initialize telemetry: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = run(args).await {
        tracing::error!(error = %e, "the github-connector daemon failed to start");
        eprintln!("the github-connector daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = GithubConnectorConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;
    manifest::ConnectorManifest::github().validate()?;
    warn_if_insecure_api_base(&config.github.api_base);

    // The own-state store: the delivery ledger and the command journal are
    // durable or they are nothing. The lease defaults to 45 s (over the
    // 30 s hold plus margin, ADR-0022 §7).
    let store = ConnectorStore::connect_and_migrate(
        &config.db.url,
        std::time::Duration::from_millis(config.journal.lease_ms),
    )
    .await?;
    tracing::info!("the github-connector store is migrated and ready");

    // The event bus is mandatory: commands, outcomes and the audit trail
    // travel on it.
    let nats_url = config.events.nats_url.clone().ok_or(
        "the guard requires the event bus (events.nats_url): the audit trail is not optional",
    )?;
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str())
            .with_name(aioverload_connectors::github::SERVICE),
    )
    .await
    .map_err(|e| format!("failed to connect to NATS at {nats_url}: {e}"))?;

    // The guard: the committed Cedar baseline, the platform's public token
    // key, and the connector journal arbitrating idempotence.
    let (schema, policies) = contracts::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let verifier =
        aioverload_iam::token::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
    let delegations = aioverload_connectors::guard::IamDelegationSource::new(
        &config.guard.iam_url,
        std::time::Duration::from_millis(config.guard.iam_connect_timeout_ms),
        std::time::Duration::from_millis(config.guard.iam_timeout_ms),
    )?;
    let command_guard = Arc::new(consumer::assemble_guard(
        verifier,
        delegations,
        authorizer,
        aioverload_iam::audit::AuditPublisher::new(
            bus.clone(),
            aioverload_connectors::github::SERVICE,
        ),
        store.clone(),
        bus.clone(),
        aioverload_connectors::github::SERVICE,
        comment::registry()?,
    ));
    tracing::info!(iam = %config.guard.iam_url, "the platform guard is armed");

    // The GitHub App client and the action consumer.
    let client = GithubClient::new(
        &config.github.api_base,
        &config.github.app_id,
        config
            .github
            .private_key
            .as_ref()
            .ok_or("github.private_key is required")?
            .expose(),
    )?;
    let timing = Timing::default();
    let handler = Arc::new(comment::CommentHandler::new(
        store.clone(),
        client,
        bus.clone(),
        timing,
    ));
    let action_task = comment::serve(command_guard, handler, bus.clone(), timing.ack_wait).await?;
    tracing::info!(
        stream = comment::ACTION_STREAM,
        durable = comment::ACTION_DURABLE,
        "serving the github action face"
    );

    // The public webhook ingress.
    let service_token = config
        .iam
        .service_token
        .clone()
        .ok_or("iam.service_token is required")?;
    let state = Arc::new(TriggerState {
        store,
        start: StartClient::new(
            bus.clone(),
            Arc::new(IamProofMinter::new(
                &config.guard.iam_url,
                service_token.expose(),
            )?),
            aioverload_connectors::github::SERVICE,
        ),
        config: Arc::new(config.clone()),
    });
    let router = aioverload_connectors::github::trigger::router(state);
    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the github webhook ingress");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("the webhook ingress server failed: {e}"))?;

    // stop the action face: an interrupted command stays reserved until its
    // lease and is then reconciled honestly by the journal and the marker
    action_task.abort();
    Ok(())
}

/// Resolves when the process receives Ctrl-C (or SIGTERM): the ingress
/// drains in-flight requests.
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
