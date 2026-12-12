//! The github-connector daemon (ADR-0022, ADR-0023): the first vendor
//! connector. Loads configuration and telemetry, assembles the shared
//! [`GithubConnectorModule`], starts its action consumer and snapshot
//! retention loop, then serves the public webhook ingress with graceful
//! shutdown on Ctrl-C.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_connectors::bootstrap::GithubConnectorModule;
use aioverload_connectors::github::SERVICE;
use aioverload_connectors::github::config::GithubConnectorConfig;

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
        tracing::error!(error = %e, "the github-connector daemon failed to start");
        eprintln!("the github-connector daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = GithubConnectorConfig::load(args.common.config.as_deref(), &args.common.set)?;
    let bind = config.http.bind.clone();
    let module = GithubConnectorModule::assemble(config, true).await?;
    let workers = module.start_workers().await?;
    let router = module.router(false)?;

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    tracing::info!(bind = %bind, "serving the github webhook ingress");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the webhook ingress server failed: {e}"))?;
    tracing::info!("the server stopped");

    workers.shutdown().await;
    Ok(())
}
