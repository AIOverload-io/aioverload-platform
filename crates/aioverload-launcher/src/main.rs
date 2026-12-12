//! The launcher daemon: loads the layered configuration, logging and
//! observability through [`aioverload_shared`], assembles the shared
//! [`LauncherModule`], starts its background workers (boot reconciler,
//! retention loops and durable NATS command face), then serves the launch
//! API with graceful shutdown on Ctrl-C.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use std::sync::Arc;

use aioverload_launcher::bootstrap::{LauncherModule, SERVICE};
use aioverload_launcher::config::LauncherConfig;
use aioverload_launcher::launch::RunCommandPort;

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
    let module = LauncherModule::assemble(config, true).await?;
    tracing::info!(
        iam = %module.config.iam.url,
        "the platform guard is armed"
    );

    let commands: Arc<dyn RunCommandPort> = Arc::new(module.launcher.clone());
    let workers = module.start_workers(commands.clone()).await?;
    let state = module.router(false, commands);

    let bind = &module.config.http.bind;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    tracing::info!(bind = %bind, "serving the launch API");

    axum::serve(
        listener,
        state.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the launch API server failed: {e}"))?;
    tracing::info!("the server stopped");

    workers.shutdown().await;
    Ok(())
}
