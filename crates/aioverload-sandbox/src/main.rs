//! The sandbox daemon: loads layered configuration, logging and observability
//! through [`aioverload_shared`], assembles the shared [`SandboxModule`],
//! starts its background workers (garbage collector and NATS command face)
//! and serves the environment API with graceful shutdown on Ctrl-C.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_sandbox::bootstrap::{SERVICE, SandboxModule};
use aioverload_sandbox::config::SandboxConfig;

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
        tracing::error!(error = %e, "the sandbox daemon failed to start");
        eprintln!("the sandbox daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = SandboxConfig::load(args.common.config.as_deref(), &args.common.set)?;
    let module = SandboxModule::assemble(config, true).await?;
    let engine_version = module.runtime.orchestrator().docker().version().await.ok();
    tracing::info!(
        engine_version = engine_version
            .map(|version| version.version)
            .unwrap_or_default()
            .as_deref()
            .unwrap_or("unknown"),
        "connected to the container engine"
    );
    tracing::info!(
        iam = %module.config.guard.iam_url,
        "the platform guard is armed"
    );

    let workers = module.start_workers().await?;
    if module.config.gc.interval_secs > 0 {
        tracing::info!("the label-based garbage collector is armed");
    }
    if module.config.commands.enabled {
        tracing::info!("serving the NATS command face");
    }

    let router = module.router(false);
    let bind = &module.config.http.bind;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    tracing::info!(bind = %bind, "serving the environment API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the environment API server failed: {e}"))?;
    tracing::info!("the server stopped");

    workers.shutdown().await;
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
