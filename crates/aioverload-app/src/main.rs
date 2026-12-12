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

fn main() {
    // Windows' default 1 MiB main-thread stack overflows unoptimized async
    // composition (composite OpenAPI + Cedar assembly); run the CLI on a
    // Tokio worker with an explicit 8 MiB stack (Linux's main-thread size).
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("failed to build the tokio runtime: {error}");
            std::process::exit(1);
        }
    };
    match runtime.block_on(async { tokio::spawn(run_cli()).await }) {
        Ok(()) => {}
        Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
        Err(join) => {
            eprintln!("the control-plane task did not complete: {join}");
            std::process::exit(1);
        }
    }
}

async fn run_cli() {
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
    let has_sandbox = config.modules.sandbox.mode.is_active();
    let worker_bind = config.worker_bind_addr().to_string();
    let app = aioverload_app::App::assemble(config).await?;

    if !has_api {
        let workers = app.start_workers().await?;
        if has_sandbox {
            let listener = tokio::net::TcpListener::bind(&worker_bind)
                .await
                .map_err(|e| {
                    format!("failed to bind the private worker face {worker_bind}: {e}")
                })?;
            let router = app.worker_router()?;
            tracing::info!(%worker_bind, "the worker role is serving its private sandbox HTTP face");
            let server = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            );
            tokio::select! {
                result = server => {
                    result.map_err(|e| format!("the private worker HTTP server failed: {e}"))?;
                }
                () = aioverload_shared::http::shutdown_signal() => {
                    tracing::info!("the control plane is draining");
                }
            }
        } else {
            tracing::info!("the worker role is running without an HTTP face");
            aioverload_shared::http::shutdown_signal().await;
            tracing::info!("the control plane is draining");
        }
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
