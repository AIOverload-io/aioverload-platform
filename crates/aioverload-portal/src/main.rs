//! The portal daemon: loads the layered configuration, logging and
//! observability through [`aioverload_shared`], then serves the static
//! assets. There is no store to migrate, no bus to connect and no guard to
//! arm — the portal holds no credential and makes no decision (ADR-0032 §1).

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_portal::{PortalConfig, SERVICE};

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
        tracing::error!(error = %e, "the portal daemon failed to start");
        eprintln!("the portal daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = PortalConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;

    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the portal assets");

    axum::serve(
        listener,
        aioverload_portal::router().into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the portal server failed: {e}"))?;
    tracing::info!("the server stopped");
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
