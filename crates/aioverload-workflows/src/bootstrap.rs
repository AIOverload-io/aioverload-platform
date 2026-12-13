//! The reusable workflows assembly shared by the standalone daemon and the
//! `aioverload-app` control plane (ADR-0038 §9, ADR-0039 §4).
//!
//! [`WorkflowsModule::assemble_worker`] boots the DBOS interpreter executor
//! (with migration and recovery) and the durable NATS command face.
//! [`WorkflowsModule::assemble_api`] serves an `api`-only process with a
//! non-executing [`dbos::Client`] read handle; [`WorkflowsModule::router`]
//! mounts the guarded `/v0` router over the hosting app's command port
//! (local `Ops` or the journaled JetStream worker face). With `migrate =
//! false` (passive data protection) it starts zero writers, executors or
//! consumers while another owner holds the store.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::outbox::{OutboxRelay, ensure_events_stream};
use aioverload_iam::OutboxAuditSink;
use aioverload_iam::audit::AuditSink;
use aioverload_iam::authorizer::Authorizer;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use axum::Router;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::SERVICE;
use crate::commands::{self, WorkflowCommandPort};
use crate::config::WorkflowsConfig;
use crate::engine::{Engine, EngineConfig};
use crate::guard;
use crate::http::AppState;
use crate::interpreter::InterpreterDeps;
use crate::openapi;
use crate::ops::Ops;
use crate::store::Store;

/// The assembled workflows module.
pub struct WorkflowsModule {
    /// The validated configuration.
    pub config: WorkflowsConfig,
    /// The own-state store.
    pub store: Store,
    /// The connected event bus.
    pub bus: aioverload_events::EventBus,
    /// The effect dependencies (bus, proof minter, launcher reader).
    pub deps: Arc<InterpreterDeps>,
    /// The Cedar authorizer.
    pub authorizer: Arc<Authorizer>,
    /// The HTTP guard state.
    pub guard_state: Arc<guard::GuardState>,
    /// The service proof minter.
    pub minter: Arc<commands::IamProofMinter>,
    /// The transactional-outbox audit sink shared by the HTTP and NATS guards.
    pub audit: Arc<dyn AuditSink>,
    /// The worker's outbox relay handle, when this is a worker module.
    outbox_worker: Option<(watch::Sender<bool>, JoinHandle<()>)>,
}

impl WorkflowsModule {
    async fn base(config: WorkflowsConfig, migrate: bool) -> SharedResult<Self> {
        if migrate {
            config.validate()?;
        } else {
            config.validate_read_only()?;
        }
        openapi::check()?;
        let store = if migrate {
            Store::connect_and_migrate(&config.db.url, Duration::from_secs(30)).await?
        } else {
            let pool = crate::store::connect(&config.db.url).await?;
            Store::new(pool, Duration::from_secs(30))
        };
        let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;

        let (schema, policies) = guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(Authorizer::new(policy_store));
        let audit: Arc<dyn AuditSink> = Arc::new(OutboxAuditSink::new(store.clone(), SERVICE));
        let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
        let read_timeouts = (
            Duration::from_millis(config.guard.iam_connect_timeout_ms),
            Duration::from_millis(config.guard.iam_timeout_ms),
        );
        let principals = guard::IamPrincipalSource::new(
            &config.guard.iam_url,
            read_timeouts.0,
            read_timeouts.1,
        )?;
        let delegations = guard::IamDelegationSource::new(
            &config.guard.iam_url,
            read_timeouts.0,
            read_timeouts.1,
        )?;
        let owners = Arc::new(commands::WorkflowOwners::new(store.clone()));
        let guard_state = Arc::new(
            guard::GuardState::new(
                openapi::contracts()?,
                verifier,
                principals,
                delegations,
                authorizer.clone(),
                audit.clone(),
                Vec::new(),
            )
            .attributes(Some(owners)),
        );

        let service_token = match config.iam.service_token.clone() {
            Some(token) => token,
            None if !migrate => String::new(),
            None => {
                return Err(
                    "iam.service_token is required: the interpreter's effect commands mint proofs with the service's own credential"
                        .into(),
                );
            }
        };
        let minter = Arc::new(commands::IamProofMinter::new(
            &config.guard.iam_url,
            service_token.clone(),
        )?);
        let deps = Arc::new(InterpreterDeps {
            bus: bus.clone(),
            minter: minter.clone(),
            launcher: crate::effects::LauncherReader::new(&config.launcher.url, service_token),
            store: store.clone(),
        });
        Ok(Self {
            config,
            store,
            bus,
            deps,
            authorizer,
            guard_state,
            minter,
            audit,
            outbox_worker: None,
        })
    }

    /// Stops the worker's outbox relay, if one was started.
    pub async fn shutdown_workers(&mut self) {
        if let Some((shutdown, handle)) = self.outbox_worker.take() {
            let _ = shutdown.send(true);
            let _ = handle.await;
        }
    }

    /// Assembles and boots the worker engine (DBOS executor + recovery) and
    /// the domain's outbox relay.
    ///
    /// # Errors
    ///
    /// Returns any config, store, bus, guard or engine boot error.
    pub async fn assemble_worker(config: WorkflowsConfig) -> SharedResult<(Self, Engine)> {
        let owner = format!("{}/{}", config.replica.id, uuid::Uuid::now_v7().simple());
        let mut module = Self::base(config, true).await?;
        module.ensure_effects_stream().await?;
        ensure_events_stream(
            &module.bus,
            "WORKFLOWS_EVENTS",
            &[
                "workflows.v0.execution.started",
                "workflows.v0.execution.completed",
            ],
        )
        .await?;
        let (outbox_shutdown, outbox_stopping) = watch::channel(false);
        let outbox_relay = aioverload_events::outbox::spawn_relay(
            OutboxRelay::new(module.store.clone(), module.bus.clone(), owner),
            outbox_stopping,
        );
        module.outbox_worker = Some((outbox_shutdown, outbox_relay));
        let engine = Engine::boot(&module.engine_config(), module.deps.clone()).await?;
        Ok((module, engine))
    }

    /// Assembles an `api`-only module: read-only DBOS client, no executor,
    /// no recovery, no stream creation, and a JetStream command port for
    /// worker-requiring mutations. When `migrate` is `false` and no DBOS
    /// schema exists yet (passive coexistence), the engine reads as empty.
    ///
    /// # Errors
    ///
    /// Returns any config, store, bus or guard error.
    pub async fn assemble_api(
        config: WorkflowsConfig,
        migrate: bool,
    ) -> SharedResult<(Self, Engine)> {
        let module = Self::base(config, migrate).await?;
        let engine = match Engine::connect_reader(&module.engine_config()).await {
            Ok(engine) => engine,
            Err(error) if !migrate => {
                tracing::warn!(error = %error, "no readable DBOS schema yet; passive workflows reads answer from the own-state store only");
                Engine::disabled()
            }
            Err(error) => return Err(error),
        };
        Ok((module, engine))
    }

    /// The engine settings of this module.
    #[must_use]
    pub fn engine_config(&self) -> EngineConfig {
        EngineConfig {
            app_name: self.config.engine.app_name.clone(),
            app_version: self.config.engine.app_version.clone(),
            database_url: self.config.db.url.clone(),
            replica: self.config.replica.clone(),
        }
    }

    /// Ensures the service's effect outcome stream (worker role only).
    ///
    /// # Errors
    ///
    /// Returns an error when the stream cannot be ensured.
    pub async fn ensure_effects_stream(&self) -> SharedResult<()> {
        self.bus
            .jetstream()
            .get_or_create_stream(
                &aioverload_events::stream::StreamSpec::new(
                    crate::effects::EFFECTS_STREAM,
                    vec![aioverload_events::subject::SubjectFilter::new(
                        crate::effects::EFFECTS_SUBJECTS,
                    )?],
                )
                .with_retention(aioverload_events::stream::Retention::Limits),
            )
            .await?;
        Ok(())
    }

    /// Builds the shared operation layer over `engine`.
    #[must_use]
    pub fn ops(&self, engine: Engine) -> Arc<Ops> {
        Ops::new(self.store.clone(), engine, self.deps.clone())
    }

    /// The guarded `/v0` router: `read_only` mounts only the read routes.
    /// Mutations go through `commands` (the local `Ops` or the JetStream
    /// worker face).
    pub fn router(
        &self,
        ops: Arc<Ops>,
        read_only: bool,
        commands: Arc<dyn WorkflowCommandPort>,
    ) -> Router {
        let state = Arc::new(AppState::new(ops, self.store.clone(), commands));
        crate::http::router(state, self.guard_state.clone(), read_only)
    }

    /// Builds the single guarded command pipeline (`CommandGuard` +
    /// `CommandHandler`) shared by the durable NATS consumer and the
    /// co-located control plane's in-process adapter. Starts no subscription.
    ///
    /// # Errors
    ///
    /// Returns any key, IAM URL or contract error.
    pub fn command_pipeline(
        &self,
        ops: Arc<Ops>,
    ) -> SharedResult<(
        Arc<aioverload_events::command_guard::CommandGuard>,
        Arc<commands::CommandHandler>,
    )> {
        let read_timeouts = (
            Duration::from_millis(self.config.guard.iam_connect_timeout_ms),
            Duration::from_millis(self.config.guard.iam_timeout_ms),
        );
        let replies = commands::ReplyPublisher::new(self.bus.clone(), SERVICE);
        let command_guard = Arc::new(commands::assemble_guard(
            guard::TokenVerifier::from_public_key(&self.config.guard.token_public_key)?,
            guard::IamDelegationSource::new(
                &self.config.guard.iam_url,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            self.authorizer.clone(),
            self.audit.clone(),
            self.store.clone(),
            replies,
            SERVICE,
        ));
        let handler = Arc::new(commands::CommandHandler::new(ops, self.store.clone()));
        Ok((command_guard, handler))
    }

    /// Starts the durable NATS command consumer (worker role, active only).
    ///
    /// # Errors
    ///
    /// Returns an error when the stream or consumer cannot start.
    pub async fn start_command_consumer(
        &self,
        ops: Arc<Ops>,
    ) -> SharedResult<Option<JoinHandle<()>>> {
        if !self.config.commands.enabled {
            return Ok(None);
        }
        let (command_guard, handler) = self.command_pipeline(ops)?;
        let durable = commands::serve_durable(
            command_guard,
            handler,
            self.bus.clone(),
            &self.config.commands.stream,
            &self.config.commands.durable,
        )
        .await?;
        tracing::info!(
            stream = %self.config.commands.stream,
            durable = %self.config.commands.durable,
            "serving the workflows NATS command face"
        );
        Ok(Some(durable))
    }
}
