//! The IAM service entrypoint: loads the layered configuration, installs
//! logging and observability, assembles the shared [`IamModule`] (store,
//! migrations, in-process Cedar contracts, day-one admin, background
//! workers) and serves the API.

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_iam_server::bootstrap::IamModule;
use aioverload_iam_server::policy_gen;
use aioverload_iam_server::state::{Config, SERVICE_NAME};

/// The CLI arguments of the IAM service: the shared flags plus this
/// service's own.
#[derive(Debug, Parser)]
pub struct Args {
    /// Generate the committed Cedar and OpenAPI contracts and exit (CI mode).
    #[arg(long)]
    write_contracts: bool,

    /// The shared platform flags.
    #[command(flatten)]
    pub common: CommonArgs,
}

/// Loads the layered configuration: file (from `--config`), `IAM_`-prefixed
/// environment, `--set` overrides.
fn load_config(args: &Args) -> SharedResult<Config> {
    aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
        file: args.common.config.as_deref(),
        env_prefix: "IAM_",
        overrides: &args.common.set,
    })
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let exit = run(args).await;
    if let Err(error) = exit {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

/// The service, separated from `main` for one exit path.
async fn run(args: Args) -> SharedResult<()> {
    if args.write_contracts {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../aioverload-iam");
        let contracts = aioverload_iam_server::openapi::contracts()?;
        let generated = policy_gen::generate(&contracts)?;
        policy_gen::write_contracts(&root, &generated)?;
        aioverload_iam_server::openapi::write_baseline(&root)?;
        println!("contracts written to contracts/");
        return Ok(());
    }

    let config = load_config(&args)?;
    let _guard = aioverload_shared::init(SERVICE_NAME, &args.common)?;

    tracing::info!(bind = %config.http.bind, "starting the IAM service");
    let bind = config.http.bind.clone();
    let module = IamModule::assemble(config, Vec::new(), true).await?;
    let workers = module.start_workers();
    let app = module.router(false)?;

    let bind: std::net::SocketAddr = bind
        .parse()
        .map_err(|_| "the configured bind address is not a valid socket address".to_string())?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;

    tracing::info!(addr = %listener.local_addr()?, "the IAM API is serving");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        aioverload_shared::http::shutdown_signal().await;
        tracing::info!("the server is draining");
    })
    .await
    .map_err(|e| format!("the HTTP server failed: {e}"))?;
    tracing::info!("the server stopped");
    workers.shutdown();
    Ok(())
}
