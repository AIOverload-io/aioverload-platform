//! The harness daemon: loads layered configuration, logging and
//! observability through [`aioverload_shared`], then serves the session
//! API — designed to live inside a sandbox environment.
//!
//! Startup order, all fail-fast:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing
//!    subscriber (this binary is the only place in the crate allowed to);
//! 2. the layered configuration loads and validates — the store, the
//!    audit bus, iam's URL and public key, and the rollout log's object
//!    store (unless the session log is ephemeral);
//! 3. the OpenAPI contract check runs — the daemon refuses to serve when
//!    any route misses its action/resource contract, and the runtime
//!    Cedar policies are generated from the same contracts plus the tool
//!    catalog (the committed baseline is what CI drift-tests);
//! 4. the session store connects and migrates;
//! 5. the event bus connects — session events and the guard's audit
//!    trail both travel on it;
//! 6. the tool catalog assembles (committed built-ins plus configured
//!    extras), the MCP servers connect, and the Cedar tool gate arms;
//! 7. the platform guard arms: tokens verify against iam's public key,
//!    fresh principals are read from the iam API with the caller's own
//!    token, and Cedar decides against the assembled baseline;
//! 8. the API serves on the shared serving stack with graceful shutdown
//!    on Ctrl-C — the `/v0` paths live in the service router itself (the
//!    accepted siblings' mounting: a nested version mount would strip
//!    the prefix before the guard could match its contracts).

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_harness::agent_loop::TurnLimits;
use aioverload_harness::guard;
use aioverload_harness::http::AppState;
use aioverload_harness::openapi;
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::ModelRegistry;
use aioverload_harness::session::{RolloutLog, SessionEvents, SessionStore};
use aioverload_harness::tools::ToolRegistry;
use aioverload_harness::{HarnessConfig, tools};

/// The service name traces and events carry.
const SERVICE: &str = "harness-service";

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
        tracing::error!(error = %e, "the harness daemon failed to start");
        eprintln!("the harness daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run(args: Args) -> SharedResult<()> {
    let config = HarnessConfig::load(args.common.config.as_deref(), &args.common.set)?;
    config.validate()?;

    // every route must declare its action/resource contract before serving
    openapi::check()?;

    // the session store
    let pool = aioverload_harness::session::connect(&config.db.url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = SessionStore::new(pool);

    // the event bus is mandatory: session events and the guard's audit
    // trail both travel on it
    let nats_url = config
        .events
        .nats_url
        .clone()
        .expect("validated: the bus is configured");
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name(SERVICE),
    )
    .await
    .map_err(|e| format!("failed to connect to NATS at {nats_url}: {e}"))?;

    // the rollout session log: the append-only artifact on the object
    // store, unless the session log is ephemeral (ADR-0011's option)
    let rollout = if config.sessions.ephemeral {
        tracing::info!("the rollout session log is ephemeral: no object store writes");
        None
    } else {
        Some(RolloutLog::new(config.s3.client()?))
    };
    let events = Arc::new(SessionEvents::connected(
        store.clone(),
        bus.clone(),
        rollout,
        config.events_quota,
    ));

    // the tool catalog: committed built-ins plus configured extras, then
    // the MCP servers, then the Cedar gate over the same generated
    // policies the guard uses
    let mut catalog = tools::ToolCatalog::load_committed()?;
    catalog.merge(config.catalogs.tools.clone())?;
    let mcp = Arc::new(tools::mcp::McpHost::connect(&config.tools.mcp_servers).await?);
    catalog.merge(mcp.tool_specs())?;
    // how the built-in exec/file tools reach the sandbox: the NATS
    // command face over the daemon's own bus (the primary, ADR-0013), the
    // HTTP API (the documented alternative), or none
    let sandbox = match config.tools.sandbox_transport {
        aioverload_harness::SandboxTransport::Nats => Some(tools::SandboxBackend::Nats {
            bus: bus.clone(),
            iam_url: config.guard.iam_url.clone(),
            timeout: Duration::from_secs(config.tools.sandbox_timeout_secs),
        }),
        aioverload_harness::SandboxTransport::Http => {
            let url =
                config.tools.sandbox_url.clone().ok_or(
                    "tools.sandbox_url is required when tools.sandbox_transport = \"http\"",
                )?;
            Some(tools::SandboxBackend::Http(url))
        }
        aioverload_harness::SandboxTransport::None => None,
    };
    let registry = Arc::new(ToolRegistry::new(
        catalog,
        mcp,
        sandbox,
        config.tools.mcp_timeout_secs,
    ));

    // the runtime Cedar policies: the routes plus the full runtime tool
    // catalog (committed plus configured) through the same generator —
    // the committed baseline covers the committed half, and CI
    // drift-tests it
    let routes = openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = Arc::new(
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
    );
    let gate = ToolGate::new(authorizer.clone(), audit.clone());
    tracing::info!(
        tools = registry.catalog().entries().len(),
        mcp_servers = registry.mcp().server_names().len(),
        "the tool registry is assembled"
    );

    // the platform guard: this service's contracts in iam's types, the
    // generated policies, the platform's public token key, fresh
    // principals read from iam with the caller's own token, and the
    // delegation introspection the chain verification reads
    let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
    let principals = guard::IamPrincipalSource::new(
        &config.guard.iam_url,
        Duration::from_millis(config.guard.iam_connect_timeout_ms),
        Duration::from_millis(config.guard.iam_timeout_ms),
    )?;
    let delegations = guard::IamDelegationSource::new(
        &config.guard.iam_url,
        Duration::from_millis(config.guard.iam_connect_timeout_ms),
        Duration::from_millis(config.guard.iam_timeout_ms),
    )?;
    tracing::info!(
        iam = %config.guard.iam_url,
        token_public_key = verifier.public_key_b64(),
        "the platform guard is armed"
    );
    let guard_state = Arc::new(
        guard::GuardState::new(
            openapi::contracts()?,
            verifier,
            principals,
            delegations,
            authorizer.clone(),
            audit,
            guard::public_routes(),
        )
        // the harness owns its sessions' data: HarnessSession attributes
        // resolve from its own store, at decision time (ADR-0012)
        .attributes(Some(Arc::new(guard::SessionAttributeResolver::new(
            store.clone(),
        )))),
    );

    // the model registry: the committed profiles plus configured extras
    // (merged by id — the dynamic-by-default promise: a backend is a
    // config entry, never a code change)
    let model_catalog = aioverload_harness::providers::ModelCatalog::load_committed()?
        .with_extras(config.catalogs.models.clone())?;
    let models = Arc::new(ModelRegistry::new(model_catalog));

    let state = Arc::new(AppState::new(
        store.clone(),
        events,
        registry,
        gate,
        models,
        TurnLimits {
            max_turn_steps: config.sessions.max_turn_steps,
            max_context_tokens: config.sessions.max_context_tokens,
        },
    ));

    // the guarded service router, served as handed over: the `/v0`
    // paths live in the routes, matching the committed contracts the
    // guard decides against (a nested version mount would strip the
    // prefix first — the accepted siblings mount this way too)
    let service = aioverload_harness::http::router(state.clone(), guard_state);

    // the NATS command face (ADR-0013, ADR-0016): the durable WorkQueue
    // consumer over the same operation layer — every instance shares the
    // one durable name, so each command is processed once
    let replies = aioverload_harness::commands::ReplyPublisher::new(bus.clone(), guard::SERVICE);
    let command_guard = Arc::new(aioverload_harness::commands::assemble_guard(
        guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?,
        guard::IamDelegationSource::new(
            &config.guard.iam_url,
            Duration::from_millis(config.guard.iam_connect_timeout_ms),
            Duration::from_millis(config.guard.iam_timeout_ms),
        )?,
        authorizer.clone(),
        aioverload_iam::audit::AuditPublisher::new(bus.clone(), guard::SERVICE),
        store.clone(),
        replies.clone(),
        guard::SERVICE,
    ));
    let command_handler = Arc::new(aioverload_harness::commands::CommandHandler::new(
        state, replies,
    ));
    let _command_face = aioverload_harness::commands::serve_durable(
        command_guard,
        command_handler,
        bus,
        aioverload_harness::commands::DEFAULT_STREAM,
        aioverload_harness::commands::DEFAULT_GROUP,
    )
    .await?;
    tracing::info!("serving the NATS command face");

    let listener = tokio::net::TcpListener::bind(&config.http.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", config.http.bind))?;
    tracing::info!(bind = %config.http.bind, "serving the session API");

    aioverload_shared::http::serve(
        listener,
        service,
        aioverload_shared::http::shutdown_signal(),
    )
    .await
}
