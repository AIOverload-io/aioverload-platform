//! The workflows daemon: loads layered configuration, logging and
//! observability through [`aioverload_shared`], assembles the shared
//! [`WorkflowsModule`] with its DBOS interpreter executor and durable NATS
//! command face, then serves the dual face with graceful shutdown on Ctrl-C.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_workflows::SERVICE;
use aioverload_workflows::bootstrap::WorkflowsModule;
use aioverload_workflows::config::WorkflowsConfig;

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
    let (module, engine) = WorkflowsModule::assemble_worker(config).await?;
    tracing::info!(
        app_version = %module.config.engine.app_version,
        "the engine is launched and the interpreter is registered"
    );

    let ops = module.ops(engine);
    let command_task = module.start_command_consumer(ops.clone()).await?;
    let commands: std::sync::Arc<dyn aioverload_workflows::commands::WorkflowCommandPort> =
        ops.clone();
    let router = module.router(ops.clone(), false, commands);

    let bind = &module.config.http.bind;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    tracing::info!(bind = %bind, "serving the workflows API");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the workflows API server failed: {e}"))?;
    tracing::info!("the server stopped");

    if let Some(command_task) = command_task {
        command_task.abort();
    }
    ops.engine.shutdown().await;
    Ok(())
}
