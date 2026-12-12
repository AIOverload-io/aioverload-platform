//! The `aioverload-app` control-plane binary: loads the layered
//! configuration (`--config`, `APP_` plus the daemons' env prefixes, `--set`),
//! installs the one shared tracing/OTLP subscriber, assembles the hosted
//! library modules and runs the configured `api` and/or `worker` roles with
//! one graceful drain on Ctrl-C / SIGTERM.

use aioverload_app::SERVICE;
use aioverload_app::config::AppConfig;
use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

/// The control-plane command line.
#[derive(Debug, Parser)]
#[command(name = "aioverload-app")]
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
        Err(error) => {
            eprintln!("failed to initialize telemetry: {error}");
            std::process::exit(1);
        }
    };

    if let Err(error) = run(args).await {
        tracing::error!(error = %error, "the control plane failed");
        eprintln!("the control plane failed: {error}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> SharedResult<()> {
    let config = AppConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;
    let bind = config.http.bind.clone();
    let has_api = config.roles.api;
    let has_worker = config.roles.worker;
    let app = aioverload_app::App::assemble(config).await?;

    if !has_api {
        let workers = app.start_workers().await?;
        tracing::info!("the worker role is running without an HTTP face");
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the control plane is draining");
        app.shutdown(workers).await;
        return Ok(());
    }

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    if has_worker {
        tracing::info!("running co-located api + worker roles");
    }
    app.serve(listener, async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the control plane is draining");
    })
    .await?;
    tracing::info!("the control plane stopped");
    Ok(())
}
