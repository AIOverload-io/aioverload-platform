//! The reusable launcher assembly shared by the standalone daemon and the
//! `aioverload-app` control plane (ADR-0038 §9, ADR-0039 §4).
//!
//! [`LauncherModule::assemble`] builds the store, bus, guard and launch
//! pipeline with zero background effects. [`LauncherModule::start_workers`]
//! claims the stable replica lease, arms the boot and periodic lease-fenced
//! reconcilers, the opt-in retention loops and the durable NATS command
//! face — only when the module is `active` and the process runs the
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

use crate::artifacts::Artifacts;
use crate::commands;
use crate::config::{HarnessRegistry, LauncherConfig};
use crate::guard;
use crate::http::AppState;
use crate::launch::{IamClient, Launcher, LauncherEvents, RunCommandPort};
use crate::openapi;
use crate::retention::RetentionLoops;
use crate::state::Store;

/// The service name traces and events carry.
pub const SERVICE: &str = "launcher-service";

/// The assembled launcher module, before any background worker starts.
pub struct LauncherModule {
    /// The validated configuration.
    pub config: Arc<LauncherConfig>,
    /// The run-state store.
    pub store: Store,
    /// The connected event bus.
    pub bus: aioverload_events::EventBus,
    /// The launch pipeline.
    pub launcher: Launcher,
    /// The Cedar authorizer shared by the HTTP and NATS guards.
    pub authorizer: Arc<Authorizer>,
    /// The HTTP guard state.
    pub guard_state: Arc<guard::GuardState>,
    /// The transactional-outbox audit sink shared by the HTTP and NATS guards.
    pub audit: Arc<dyn AuditSink>,
}

impl LauncherModule {
    /// Assembles the module from configuration. When `migrate` is `false`
    /// (passive coexistence), no migration runs against the store.
    ///
    /// # Errors
    ///
    /// Returns any config, catalog, contract, store, bus or guard error.
    pub async fn assemble(config: LauncherConfig, migrate: bool) -> SharedResult<Self> {
        config.validate()?;
        let config = Arc::new(config);
        let registry = HarnessRegistry::assemble(&config.catalog)?;
        openapi::check()?;

        let pool = crate::state::connect(&config.db.url).await?;
        if migrate {
            crate::state::migrate(&pool).await?;
        }
        let store = Store::new(pool);
        let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;
        let artifacts = Artifacts::from_config(&config.artifacts, &config.retention)?;
        if artifacts.is_none() {
            tracing::warn!(
                "artifacts.s3 is unset: run logs and event logs are not uploaded — configure the object store to keep them"
            );
        }

        let (schema, policies) = guard::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(Authorizer::new(policy_store));
        let audit: Arc<dyn AuditSink> =
            Arc::new(OutboxAuditSink::new(store.clone(), guard::SERVICE));
        let verifier = guard::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
        let read_timeouts = (
            Duration::from_millis(config.iam.connect_timeout_ms),
            Duration::from_millis(config.iam.timeout_ms),
        );
        let principals =
            guard::IamPrincipalSource::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
        let delegations =
            guard::IamDelegationSource::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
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
            .attributes(Some(Arc::new(guard::RunAttributeResolver::new(
                store.clone(),
            )))),
        );

        let iam_client = IamClient::new(&config.iam.url, read_timeouts.0, read_timeouts.1)?;
        let launcher = Launcher::new(
            store.clone(),
            iam_client,
            registry,
            config.clone(),
            LauncherEvents::connected(bus.clone()),
            artifacts,
        );

        Ok(Self {
            config,
            store,
            bus,
            launcher,
            authorizer,
            guard_state,
            audit,
        })
    }

    /// The guarded `/v0` router: `read_only` mounts only the read routes;
    /// `commands` is the single run command port for create/stop.
    pub fn router(&self, read_only: bool, commands: Arc<dyn RunCommandPort>) -> Router {
        let state = Arc::new(AppState::new(self.launcher.clone(), commands));
        crate::http::router(state, self.guard_state.clone(), read_only)
    }

    /// Runs the boot reconciler and arms retention plus the durable NATS
    /// command face. Verified NATS commands drive `port` (the control
    /// plane's `LaunchDefinedAgent`, or the direct `Launcher` pipeline).
    ///
    /// # Errors
    ///
    /// Returns an error when reconciliation or the command face fails.
    pub async fn start_workers(
        &self,
        port: Arc<dyn RunCommandPort>,
    ) -> SharedResult<LauncherWorkers> {
        self.launcher.claim_replica().await?;
        let closed = self.launcher.reconcile_boot().await?;
        if closed > 0 {
            tracing::info!(
                runs = closed,
                "the boot reconciler closed reclaimable runs left by a dead launcher owner"
            );
        }
        let owner = format!(
            "{}/{}",
            self.config.replica.id,
            uuid::Uuid::now_v7().simple()
        );
        let reconcile_launcher = self.launcher.clone();
        let reconcile_interval = self.config.replica.heartbeat_interval();
        let (reconcile_shutdown, reconcile_stopping) = watch::channel(false);
        let reconcile_task = spawn_periodic(
            self.store.clone(),
            "launcher.reconcile",
            owner.clone(),
            reconcile_interval,
            reconcile_interval,
            false,
            reconcile_stopping,
            move || {
                let launcher = reconcile_launcher.clone();
                async move {
                    let closed = launcher.reconcile().await?;
                    if closed > 0 {
                        tracing::info!(
                            runs = closed,
                            "the periodic reconciler reclaimed expired runs"
                        );
                    }
                    Ok(())
                }
            },
        );

        ensure_events_stream(&self.bus, "LAUNCHER_EVENTS", &["agent.v0.>", "run.v0.>"]).await?;
        let (outbox_shutdown, outbox_stopping) = watch::channel(false);
        let outbox_task = aioverload_events::outbox::spawn_relay(
            OutboxRelay::new(self.store.clone(), self.bus.clone(), owner.clone()),
            outbox_stopping,
        );

        let retention_loops = RetentionLoops::start(
            self.store.clone(),
            self.launcher.artifacts.clone(),
            self.config.retention,
            self.config.events_retention,
            owner,
        );
        if retention_loops.is_active() {
            tracing::info!("the launcher retention loops are armed (opt-in, ADR-0027)");
        }

        let command_task = if self.config.commands.enabled {
            let read_timeouts = (
                Duration::from_millis(self.config.iam.connect_timeout_ms),
                Duration::from_millis(self.config.iam.timeout_ms),
            );
            let replies = commands::ReplyPublisher::new(self.bus.clone(), guard::SERVICE);
            let command_guard = Arc::new(commands::assemble_guard(
                guard::TokenVerifier::from_public_key(&self.config.guard.token_public_key)?,
                guard::IamDelegationSource::new(
                    &self.config.iam.url,
                    read_timeouts.0,
                    read_timeouts.1,
                )?,
                self.authorizer.clone(),
                self.audit.clone(),
                self.store.clone(),
                replies,
                guard::SERVICE,
            ));
            let handler = commands::CommandHandler::new(
                self.launcher.clone(),
                self.config.sandbox.service_token.clone(),
            )
            .with_port(port);
            let durable = commands::serve_durable(
                command_guard,
                Arc::new(handler),
                self.bus.clone(),
                &self.config.commands.stream,
                &self.config.commands.durable,
            )
            .await?;
            tracing::info!(
                stream = %self.config.commands.stream,
                durable = %self.config.commands.durable,
                "serving the launcher NATS command face"
            );
            Some(durable)
        } else {
            None
        };

        Ok(LauncherWorkers {
            launcher: self.launcher.clone(),
            retention_loops,
            reconcile_shutdown,
            reconcile_task,
            outbox_shutdown,
            outbox_task,
            command_task,
        })
    }
}

/// The background workers of an active launcher module.
pub struct LauncherWorkers {
    launcher: Launcher,
    retention_loops: RetentionLoops,
    reconcile_shutdown: watch::Sender<bool>,
    reconcile_task: JoinHandle<()>,
    outbox_shutdown: watch::Sender<bool>,
    outbox_task: JoinHandle<()>,
    command_task: Option<JoinHandle<()>>,
}

impl LauncherWorkers {
    /// Stops the reconciler, outbox relay, retention loops, consumer and
    /// lease heartbeats, releasing the replica identity lease on a clean
    /// drain.
    pub async fn shutdown(self) {
        let _ = self.reconcile_shutdown.send(true);
        let _ = self.outbox_shutdown.send(true);
        if let Some(task) = self.command_task {
            task.abort();
        }
        let _ = self.reconcile_task.await;
        let _ = self.outbox_task.await;
        self.retention_loops.shutdown().await;
        self.launcher.shutdown_leases().await;
    }
}
