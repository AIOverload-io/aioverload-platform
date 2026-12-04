//! The bridge daemon: loads the env-driven configuration, logging and
//! observability through [`aioverload_shared`], then serves the deployment.
//!
//! Startup order — the configuration load and every validation fail fast;
//! the two boot dials (step 3, and the initial exchange of step 5 for D2)
//! ride the bounded boot retry (`BRIDGE_BOOT_RETRIES`,
//! `BRIDGE_BOOT_RETRY_DELAY_MS`, on by default), so a bridge composed
//! before its bus networking is wired waits instead of dying:
//!
//! 1. [`aioverload_shared::init`] installs the one global tracing
//!    subscriber (this binary is the only place in the crate allowed to);
//! 2. the configuration loads from the `BRIDGE_*` environment and
//!    validates (the shape's coordinates must be consistent);
//! 3. the event backbone connects — the command face, the emitted events
//!    and the guard's audit trail all travel on it;
//! 4. the platform guard arms: caller proofs verify against iam's public
//!    key, delegation chains introspect over iam's API, Cedar decides
//!    against the committed baseline, decisions audit on the bus, and the
//!    owner gate resolves from the immutable config owner (ADR-0019 §3);
//! 5. the relay of the configured shape arms: D1 binds the agent-facing
//!    listener; D2 exchanges the deployment credential and spawns its
//!    half-life renewal;
//! 6. the durable command face serves on the `BRIDGE_CMD` WorkQueue
//!    stream, one durable per deployment;
//! 7. the `ready` status is published on `bridge.v0.deployment.<id>.evt.status`.
//!
//! Shutdown is the shared Ctrl-C signal: the `stopping` status is
//! published, then the tasks abort — commands in flight stay in the
//! stream for the next bridge, and forced cleanup never depends on the
//! bridge (ADR-0015 §3).

use std::sync::Arc;

use aioverload_events::bus::AuthCredential;
use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use aioverload_shared::tracing;
use clap::Parser;

use aioverload_bridge::config::{BridgeConfig, Shape};
use aioverload_bridge::{credentials, face, relay};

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
    let _guard = match aioverload_shared::init(face::SERVICE, &args.common) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("failed to initialize telemetry: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = run().await {
        tracing::error!(error = %e, "the bridge daemon failed to start");
        eprintln!("the bridge daemon failed to start: {e}");
        std::process::exit(1);
    }
}

/// Everything after telemetry init, in startup order.
async fn run() -> SharedResult<()> {
    let config = BridgeConfig::from_env()?;
    tracing::info!(config = ?config, "the bridge configuration loaded");

    // the event backbone is mandatory: the command face, the emitted
    // events and the audit trail all travel on it. The per-deployment
    // account-signed user JWT (ADR-0021) rides the events crate's shared
    // in-memory credential — the auth callback reads the current material
    // on every connect attempt, so the renewal loop's swap recovers a
    // dropped client with no rebuild. The legacy static pair
    // (`BRIDGE_NATS_USER`/`BRIDGE_NATS_PASSWORD`) remains the explicit
    // dev/alternative path for stacks without an operator (async-nats
    // ignores URL userinfo — the pair is the only legacy path).
    let mut bus_options = aioverload_events::BusOptions::new(config.nats_url.expose().to_string())
        .with_name(face::SERVICE)
        .with_initial_connect_retry(config.boot_retries, config.boot_retry_delay);
    let mut bus_credential_manager = None;
    if let (Some(jwt), Some(seed), Some(expires_at)) = (
        &config.nats_jwt,
        &config.nats_seed,
        config.nats_jwt_expires_at,
    ) {
        let credential = AuthCredential::new(jwt.expose().to_string(), seed.expose().to_string());
        bus_options = bus_options.with_auth_credential(credential.clone());
        let manager = credentials::BusCredentialManager::new(
            credentials::IamClient::new(
                &config.iam_url,
                config.iam_connect_timeout,
                config.iam_timeout,
            )?,
            config.deployment_id,
            credential,
            seed.clone(),
            jwt.expose(),
            expires_at,
        );
        bus_credential_manager = Some(manager);
    } else if let (Some(user), Some(password)) = (&config.nats_user, &config.nats_password) {
        bus_options = bus_options.with_user_and_password(user.clone(), password.expose());
    }
    let bus = aioverload_events::EventBus::connect(bus_options)
        .await
        .map_err(|e| format!("failed to connect to the NATS bus: {e}"))?;

    // the platform guard: caller proofs verify against iam's public key,
    // chains introspect over iam's API, Cedar decides on the committed
    // baseline, decisions audit on the bus, and the owner gate resolves
    // from the immutable config owner — never from a payload
    let (schema, policies) = face::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let verifier = aioverload_iam::token::TokenVerifier::from_public_key(&config.token_public_key)?;
    let delegations = face::IamCommandDelegations::new(
        &config.iam_url,
        config.iam_connect_timeout,
        config.iam_timeout,
    )?;
    let events = face::BridgeEvents::new(bus.clone(), config.deployment_id, face::SERVICE);
    let dedup = face::RepublishingIdempotency::new(face::MemoryIdempotency::new(), events.clone());
    let guard = Arc::new(
        aioverload_events::command_guard::CommandGuard::new(
            face::registry()?,
            Arc::new(face::IamProofVerifier::new(verifier)),
            Arc::new(delegations),
            Arc::new(face::CedarCommandAuthorizer::new(authorizer)),
            Arc::new(face::CommandAuditBridge::new(
                aioverload_iam::audit::AuditPublisher::new(bus.clone(), face::SERVICE),
                face::SERVICE,
            )),
            Arc::new(dedup),
            face::SERVICE,
        )
        .with_owners(Some(Arc::new(face::ConfigOwners::new(
            config.deployment_id,
            config.owner_id,
        )))),
    );

    // the relay of the configured shape
    let mut tasks = Vec::new();
    // the bus is up: the per-deployment credential renews at half-life from
    // here on — a client dropped at JWT expiry recovers through the shared
    // in-memory slot, no rebuild, nothing on disk (ADR-0021 §6)
    if let Some(manager) = &bus_credential_manager {
        tasks.push(manager.spawn_renewal());
    }
    let relay = match config.shape {
        Shape::D1 => {
            let relay = relay::AgentRelay::new(
                config.deployment_id,
                config.agent_alias.clone(),
                events.clone(),
                config.reply_timeout,
            );
            tasks.push(relay.listen(&config.listen_addr).await?);
            tracing::info!(bind = %config.listen_addr, agent = %config.agent_alias, "the agent-facing listener serves");
            relay::Relay::D1(relay)
        }
        Shape::D2 => {
            let client = credentials::IamClient::new(
                &config.iam_url,
                config.iam_connect_timeout,
                config.iam_timeout,
            )?;
            let manager = credentials::TokenManager::boot_with_retry(
                client,
                config
                    .api_key
                    .clone()
                    .expect("the config validated the key"),
                config
                    .delegation_id
                    .expect("the config validated the delegation"),
                config.boot_retries,
                config.boot_retry_delay,
            )
            .await?;
            tasks.push(manager.spawn_renewal());
            relay::Relay::D2(relay::HarnessRelay::new(
                config.session_id.expect("the config validated the session"),
                bus.clone(),
                manager,
                events.clone(),
                config.reply_timeout,
            ))
        }
    };

    // the durable command face: one durable per deployment on the shared
    // WorkQueue stream
    let handler = Arc::new(face::BridgeHandler::new(relay, events.clone()));
    tasks.push(
        face::serve_durable(
            guard,
            handler,
            bus.clone(),
            &config.stream,
            &config.evt_stream,
            &config.durable,
            config.deployment_id,
            config.ensure_streams,
        )
        .await?,
    );

    events
        .status(
            "ready",
            serde_json::json!({
                "shape": config.shape.as_str(),
                "owner_id": config.owner_id,
                "stream": config.stream,
                "durable": config.durable,
            }),
        )
        .await;
    tracing::info!(
        deployment = %config.deployment_id,
        shape = config.shape.as_str(),
        "the bridge serves the deployment"
    );

    // the shared shutdown signal: publish the stopping status, then abort
    // — commands in flight stay in the stream for the next bridge
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %error, "the shutdown signal could not be installed");
    }
    events
        .status(
            "stopping",
            serde_json::json!({ "reason": "shutdown signal" }),
        )
        .await;
    for task in tasks {
        task.abort();
    }
    Ok(())
}
