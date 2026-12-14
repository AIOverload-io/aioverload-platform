//! The reusable sandbox assembly shared by the standalone daemon and the
//! `aioverload-app` control plane (ADR-0038 §9, ADR-0039 §4).
//!
//! [`SandboxModule::assemble`] wires the catalogs, the Docker
//! [`RuntimeBackend`](crate::runtime::RuntimeBackend), the idempotence
//! store, the bus and the IAM guard without starting any background effect;
//! [`SandboxModule::assemble_api`]
//! wires a socket-free `app-api` (Postgres `StoreOwners`, no Docker client).
//! [`SandboxModule::start_workers`] is the single place that arms the
//! label-based garbage collector and the durable NATS command consumer —
//! called only when the module is `active` and the process runs the
//! `worker` role.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::outbox::{OutboxRelay, ensure_events_stream};
use aioverload_events::ticks::spawn_periodic;
use aioverload_iam::OutboxAuditSink;
use aioverload_iam::audit::AuditSink;
use aioverload_iam::authorizer::Authorizer;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use axum::Router;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::SandboxConfig;
use crate::guard;
use crate::http::AppState;
use crate::openapi;
use crate::runtime::DockerRuntime;
use crate::services::ServiceCatalog;
use crate::store::Store;
use crate::toolsets::ToolsetCatalog;

/// The service name traces, events and audit carry.
pub const SERVICE: &str = "sandbox-service";

/// The assembled sandbox module: state and guard, with zero background
/// workers started until [`SandboxModule::start_workers`] is called.
pub struct SandboxModule {
    /// The validated module configuration.
    pub config: SandboxConfig,
    /// The durable get-or-create and command-journal store.
    pub store: Store,
    /// The local Docker/Podman runtime backend (`None` on a socket-free
    /// `app-api` assembled with [`Self::assemble_api`]).
    pub runtime: Option<DockerRuntime>,
    toolsets: Vec<crate::toolsets::ToolsetEntry>,
    /// The connected event bus.
    pub bus: aioverload_events::EventBus,
    /// The Cedar authorizer shared by the HTTP and NATS guards.
    pub authorizer: Arc<Authorizer>,
    /// The HTTP guard state.
    pub guard_state: Arc<guard::GuardState>,
    /// The transactional-outbox audit sink shared by the HTTP and NATS guards.
    pub audit: Arc<dyn AuditSink>,
}

impl SandboxModule {
    /// Connects the local container engine and assembles the module. When
    /// `migrate` is `false` (passive coexistence), no migration runs against
    /// the store.
    ///
    /// # Errors
    ///
    /// Returns any catalog, contract, engine, store, bus or guard error.
    pub async fn assemble(config: SandboxConfig, migrate: bool) -> SharedResult<Self> {
        let toolsets = ToolsetCatalog::with_extras(config.catalogs.toolsets.clone())?;
        let services = ServiceCatalog::with_extras(config.catalogs.services.clone())?;
        let runtime = DockerRuntime::connect(toolsets, services).await?;
        Self::with_runtime(config, runtime, migrate).await
    }

    /// Assembles a socket-free `app-api` module: no Docker client is
    /// constructed (bollard's default Unix-socket probe requires
    /// `/var/run/docker.sock` to exist), ownership resolves from Postgres
    /// (`StoreOwners`), and runtime effects hand off through
    /// [`Self::api_router`].
    ///
    /// # Errors
    ///
    /// Returns any config, contract, store, bus or guard error.
    pub async fn assemble_api(config: SandboxConfig, migrate: bool) -> SharedResult<Self> {
        Self::assemble_with(config, None, migrate).await
    }

    /// Assembles the module over an already-connected Docker runtime.
    ///
    /// # Errors
    ///
    /// Returns any config, contract, store, bus or guard error.
    pub async fn with_runtime(
        config: SandboxConfig,
        runtime: DockerRuntime,
        migrate: bool,
    ) -> SharedResult<Self> {
        Self::assemble_with(config, Some(runtime), migrate).await
    }

    async fn assemble_with(
        config: SandboxConfig,
        runtime: Option<DockerRuntime>,
        migrate: bool,
    ) -> SharedResult<Self> {
        config.validate()?;
        openapi::check()?;
        let toolsets = ToolsetCatalog::with_extras(config.catalogs.toolsets.clone())?
            .entries()
            .to_vec();
        let pool = crate::store::connect(&config.db.url).await?;
        if migrate {
            crate::store::migrate(&pool).await?;
        }
        let store = Store::new(pool);
        let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;

        let (schema, policies) = guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(Authorizer::new(policy_store));
        let audit: Arc<dyn AuditSink> =
            Arc::new(OutboxAuditSink::new(store.clone(), guard::SERVICE));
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
        let attributes: Arc<dyn aioverload_iam::resource::AttributeResolver> = match &runtime {
            Some(runtime) => Arc::new(runtime.orchestrator().clone()),
            None => Arc::new(crate::store::StoreOwners(store.clone())),
        };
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
            .attributes(Some(attributes)),
        );

        Ok(Self {
            config,
            store,
            runtime,
            toolsets,
            bus,
            authorizer,
            guard_state,
            audit,
        })
    }

    fn docker(&self) -> &DockerRuntime {
        self.runtime
            .as_ref()
            .expect("the Docker runtime is assembled on worker and co-located roles")
    }

    /// The shared HTTP state over this module's runtime and store.
    #[must_use]
    pub fn app_state(&self) -> Arc<AppState> {
        let runtime = self.docker();
        Arc::new(AppState::with_runtime(
            Arc::new(runtime.clone()),
            runtime.orchestrator().clone(),
            self.store.clone(),
        ))
    }

    /// The guarded `/v0` router: the full face when `read_only` is `false`,
    /// or only the explicitly read-only routes when `read_only` is `true`.
    pub fn router(&self, read_only: bool) -> Router {
        crate::http::router(self.app_state(), self.guard_state.clone(), read_only)
    }

    /// The split `app-api` router: the same guarded `/v0` routes and Cedar
    /// baseline, with ownership resolved from Postgres (`StoreOwners`) and
    /// every runtime operation handed to `app-worker` through
    /// [`WorkerSandbox`](crate::port::WorkerSandbox) — zero Docker socket
    /// requirement at boot or on any sandbox route. `read_only` mounts only
    /// the passive read routes.
    ///
    /// # Errors
    ///
    /// Returns an error when the guard state cannot be assembled.
    pub fn api_router(&self, read_only: bool) -> SharedResult<Router> {
        let toolsets = self.toolsets.clone();
        let commands = Arc::new(crate::port::WorkerSandbox {
            bus: self.bus.clone(),
            iam_url: self.config.guard.iam_url.clone(),
            worker_url: self.config.worker_url.clone(),
            timeout: crate::port::DEFAULT_WORKER_COMMAND_TIMEOUT,
            toolsets: toolsets.clone(),
        });
        Ok(crate::http::router(
            Arc::new(AppState::with_commands(toolsets, commands)),
            self.guard_state.clone(),
            read_only,
        ))
    }

    /// The private `app-worker` HTTP face (served only when the worker
    /// role runs without the public `api` role): the real guarded sandbox
    /// router owning Docker operations for the documented HTTP exceptions.
    pub fn worker_router(&self) -> Router {
        self.router(false)
    }

    /// Arms the single-executor label-based garbage collector, the outbox
    /// relay and the durable NATS command consumer. Never called in
    /// `passive` mode or on an `api`-only process.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream or command consumer cannot start.
    pub async fn start_workers(&self) -> SharedResult<SandboxWorkers> {
        let runtime = self.docker().clone();
        let owner = format!("{SERVICE}/{}", uuid::Uuid::now_v7().simple());
        let (gc_shutdown, gc_stopping) = watch::channel(false);
        let gc = if self.config.gc.interval_secs > 0 {
            let runtime = runtime.clone();
            let max_age = Duration::from_secs(self.config.gc.max_age_secs);
            let interval = Duration::from_secs(self.config.gc.interval_secs.max(1));
            Some(spawn_periodic(
                self.store.clone(),
                "sandbox.gc",
                owner.clone(),
                interval,
                interval,
                true,
                gc_stopping,
                move || {
                    let runtime = runtime.clone();
                    async move {
                        sweep(&runtime, max_age).await;
                        Ok(())
                    }
                },
            ))
        } else {
            None
        };

        ensure_events_stream(&self.bus, "SANDBOX_EVENTS", &["sandbox.v0.env.*"]).await?;
        let (outbox_shutdown, outbox_stopping) = watch::channel(false);
        let outbox = aioverload_events::outbox::spawn_relay(
            OutboxRelay::new(self.store.clone(), self.bus.clone(), owner),
            outbox_stopping,
        );

        let commands = if self.config.commands.enabled {
            let read_timeouts = (
                Duration::from_millis(self.config.guard.iam_connect_timeout_ms),
                Duration::from_millis(self.config.guard.iam_timeout_ms),
            );
            let replies = crate::commands::ReplyPublisher::new(self.bus.clone(), guard::SERVICE);
            let command_guard = Arc::new(crate::commands::assemble_guard(
                guard::TokenVerifier::from_public_key(&self.config.guard.token_public_key)?,
                guard::IamDelegationSource::new(
                    &self.config.guard.iam_url,
                    read_timeouts.0,
                    read_timeouts.1,
                )?,
                self.authorizer.clone(),
                self.audit.clone(),
                self.store.clone(),
                runtime.orchestrator().clone(),
                replies,
                guard::SERVICE,
            ));
            let handler = Arc::new(crate::commands::CommandHandler::new(
                self.store.clone(),
                runtime.orchestrator().clone(),
            ));
            let durable = crate::commands::serve_durable(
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
                "serving the sandbox NATS command face"
            );
            Some(durable)
        } else {
            None
        };

        Ok(SandboxWorkers {
            gc_shutdown,
            gc,
            outbox_shutdown,
            outbox,
            commands,
        })
    }
}

/// The background workers of an active sandbox module.
pub struct SandboxWorkers {
    gc_shutdown: watch::Sender<bool>,
    gc: Option<JoinHandle<()>>,
    outbox_shutdown: watch::Sender<bool>,
    outbox: JoinHandle<()>,
    commands: Option<JoinHandle<()>>,
}

impl SandboxWorkers {
    /// Stops the command consumer, outbox relay and garbage collector
    /// between sweeps, never mid-destroy.
    pub async fn shutdown(self) {
        let _ = self.outbox_shutdown.send(true);
        let _ = self.gc_shutdown.send(true);
        if let Some(task) = self.commands {
            task.abort();
        }
        let _ = self.outbox.await;
        if let Some(handle) = self.gc
            && let Err(error) = handle.await
        {
            tracing::warn!(error = %error, "the garbage collector did not stop cleanly");
        }
    }
}

async fn sweep(runtime: &DockerRuntime, max_age: Duration) {
    use crate::runtime::RuntimeBackend;
    match runtime.gc_sweep(max_age).await {
        Ok(destroyed) if !destroyed.is_empty() => {
            tracing::info!(
                count = destroyed.len(),
                "garbage-collected abandoned environments"
            );
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "the garbage-collection sweep failed"),
    }
}
