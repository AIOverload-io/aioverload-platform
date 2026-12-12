//! The workitems daemon: loads layered configuration, logging and
//! observability through [`aioverload_shared`], assembles the shared
//! [`WorkitemsModule`] (sole Story assignment/decision orchestrator), starts
//! the command/action consumers and the reconciler, then serves the dual
//! face with graceful shutdown on Ctrl-C.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_workitems::bootstrap::WorkitemsModule;
use aioverload_workitems::config::WorkitemsConfig;
use aioverload_workitems::{SERVICE, action};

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
    let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;
    let flow = WorkitemsModule::jetstream_flow(&config, &bus, true)?;
    let module = WorkitemsModule::assemble(config, true, flow).await?;
    let workers = module.start_workers().await?;
    tracing::info!(
        stream = action::ACTION_STREAM,
        "serving the record-proposal action face"
    );

    let router = module.router(false);
    let bind = &module.config.http.bind;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    tracing::info!(bind = %bind, "serving the workitems API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the workitems API server failed: {e}"))?;
    tracing::info!("the server stopped");

    workers.shutdown();
    Ok(())
}
