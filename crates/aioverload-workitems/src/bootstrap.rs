//! The reusable workitems assembly shared by the standalone daemon and the
//! `aioverload-app` control plane (ADR-0038 §9, ADR-0039 §1/§4).
//!
//! Story assignment/decision orchestration stays solely in
//! [`crate::ops::Ops`]. [`WorkitemsModule::assemble`] wires the store, bus,
//! guard and operation layer with zero background effects;
//! [`WorkitemsModule::start_workers`] arms the durable command consumer, the
//! record-proposal/implementation action consumer and the reconciler — only
//! when the module is `active` and the process runs the `worker` role.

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

use crate::commands;
use crate::config::WorkitemsConfig;
use crate::events::Events;
use crate::guard;
use crate::http::AppState;
use crate::openapi;
use crate::ops::Ops;
use crate::reconcile::{ExecutionReader, Reconciler, spawn as spawn_reconciler};
use crate::start::{FlowCommandPort, StartClient};
use crate::store::Store;
use crate::{SERVICE, action};

/// The assembled workitems module.
pub struct WorkitemsModule {
    /// The validated configuration.
    pub config: WorkitemsConfig,
    /// The own-state store.
    pub store: Store,
    /// The connected event bus.
    pub bus: aioverload_events::EventBus,
    /// The operation layer (sole Story assignment/decision orchestrator).
    pub ops: Arc<Ops>,
    /// The Cedar authorizer.
    pub authorizer: Arc<Authorizer>,
    /// The HTTP guard state.
    pub guard_state: Arc<guard::GuardState>,
    /// The transactional-outbox audit sink shared by the HTTP and NATS guards.
    pub audit: Arc<dyn AuditSink>,
}

impl WorkitemsModule {
    /// Builds the guarded, journaled JetStream Flow adapter used by the
    /// standalone daemon and split `app-api` / `app-worker` processes. In
    /// passive mode (`migrate = false`) a missing service credential stays
    /// empty because no command can be published.
    ///
    /// # Errors
    ///
    /// Returns an error when an active module lacks its service credential
    /// or the IAM URL is invalid.
    pub fn jetstream_flow(
        config: &WorkitemsConfig,
        bus: &aioverload_events::EventBus,
        migrate: bool,
    ) -> SharedResult<Arc<dyn FlowCommandPort>> {
        let service_token = match config.iam.service_token.clone() {
            Some(token) => token,
            None if !migrate => String::new(),
            None => return Err("iam.service_token is required".into()),
        };
        let minter = Arc::new(commands::IamProofMinter::new(
            &config.guard.iam_url,
            service_token.clone(),
        )?);
        Ok(Arc::new(StartClient::new(
            bus.clone(),
            minter,
            service_token,
        )))
    }

    /// Assembles the module over the app-wired Flow `flow` port. When
    /// `migrate` is `false` (passive coexistence), no migration runs against
    /// the store.
    ///
    /// # Errors
    ///
    /// Returns any config, contract, store, bus or guard error.
    pub async fn assemble(
        config: WorkitemsConfig,
        migrate: bool,
        flow: Arc<dyn FlowCommandPort>,
    ) -> SharedResult<Self> {
        if migrate {
            config.validate()?;
        } else {
            config.validate_read_only()?;
        }
        openapi::check()?;
        let store = if migrate {
            Store::connect_and_migrate(&config.db.url, Duration::from_secs(45)).await?
        } else {
            let pool = crate::store::connect(&config.db.url).await?;
            Store::new(pool, Duration::from_secs(45))
        };
        let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;
        let events = Events::connected(store.clone());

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
        let owners = Arc::new(commands::WorkitemsOwners::new(store.clone()));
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

        let ops = Ops::new(
            store.clone(),
            events,
            audit.clone(),
            guard::IamDelegationSource::new(
                &config.guard.iam_url,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            flow,
            (
                config.story_workflow.name.clone(),
                config.story_workflow.version,
            ),
            (
                config.implementation_workflow.name.clone(),
                config.implementation_workflow.version,
            ),
        );

        Ok(Self {
            config,
            store,
            bus,
            ops,
            authorizer,
            guard_state,
            audit,
        })
    }

    /// The guarded `/v0` router: `read_only` mounts only the read routes.
    pub fn router(&self, read_only: bool) -> Router {
        let state = Arc::new(AppState {
            ops: self.ops.clone(),
        });
        crate::http::router(state, self.guard_state.clone(), read_only)
    }

    /// Arms the durable command consumer, the action consumer and the
    /// periodic reconciler. Never called in `passive` mode or on an
    /// `api`-only process.
    ///
    /// # Errors
    ///
    /// Returns an error when a consumer cannot start.
    pub async fn start_workers(&self) -> SharedResult<WorkitemsWorkers> {
        let read_timeouts = (
            Duration::from_millis(self.config.guard.iam_connect_timeout_ms),
            Duration::from_millis(self.config.guard.iam_timeout_ms),
        );
        let owner = format!("{SERVICE}/{}", uuid::Uuid::now_v7().simple());
        ensure_events_stream(
            &self.bus,
            "WORKITEMS_EVENTS",
            &[
                "workitems.v0.item.*",
                "workitems.v0.project.*",
                "workitems.v0.proposal.*",
                "workitems.v0.implementation.*",
            ],
        )
        .await?;
        let (outbox_shutdown, outbox_stopping) = watch::channel(false);
        let outbox_task = aioverload_events::outbox::spawn_relay(
            OutboxRelay::new(self.store.clone(), self.bus.clone(), owner.clone()),
            outbox_stopping,
        );

        let command_replies = commands::ReplyPublisher::new(self.bus.clone(), SERVICE);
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
            command_replies,
            SERVICE,
        ));
        let command_handler = Arc::new(commands::CommandHandler::new(
            self.ops.clone(),
            self.store.clone(),
        ));
        let command_task =
            commands::serve_durable(command_guard, command_handler, self.bus.clone()).await?;

        let action_guard = Arc::new(action::assemble_guard(
            guard::TokenVerifier::from_public_key(&self.config.guard.token_public_key)?,
            guard::IamDelegationSource::new(
                &self.config.guard.iam_url,
                read_timeouts.0,
                read_timeouts.1,
            )?,
            self.authorizer.clone(),
            self.audit.clone(),
            self.store.clone(),
            self.bus.clone(),
            SERVICE,
        ));
        let action_handler = Arc::new(action::ActionHandler::new(
            self.ops.clone(),
            self.store.clone(),
            self.bus.clone(),
        ));
        let action_task = action::serve(action_guard, action_handler, self.bus.clone()).await?;

        let service_token = self.ops.start.service_token();
        let reconciler = Arc::new(Reconciler::new(
            self.ops.clone(),
            self.ops.start.clone(),
            ExecutionReader::new(&self.config.workflows.url, service_token),
            (
                self.config.story_workflow.name.clone(),
                self.config.story_workflow.version,
            ),
            (
                self.config.implementation_workflow.name.clone(),
                self.config.implementation_workflow.version,
            ),
        ));
        let reconcile_interval = Duration::from_secs(self.config.reconcile.interval_secs);
        let (reconcile_shutdown, reconcile_stopping) = watch::channel(false);
        let reconcile_task = spawn_reconciler(
            self.store.clone(),
            reconciler,
            owner,
            reconcile_interval,
            reconcile_stopping,
        );
        tracing::info!("the workitems consumers, outbox relay and reconciler are armed");

        Ok(WorkitemsWorkers {
            outbox_shutdown,
            outbox_task,
            command_task,
            action_task,
            reconcile_shutdown,
            reconcile_task,
        })
    }
}

/// The background workers of an active workitems module.
pub struct WorkitemsWorkers {
    outbox_shutdown: watch::Sender<bool>,
    outbox_task: JoinHandle<()>,
    command_task: JoinHandle<()>,
    action_task: JoinHandle<()>,
    reconcile_shutdown: watch::Sender<bool>,
    reconcile_task: JoinHandle<()>,
}

impl WorkitemsWorkers {
    /// Aborts the consumers and drains the outbox relay and reconciler.
    pub async fn shutdown(self) {
        let _ = self.outbox_shutdown.send(true);
        let _ = self.reconcile_shutdown.send(true);
        self.command_task.abort();
        self.action_task.abort();
        let _ = self.outbox_task.await;
        let _ = self.reconcile_task.await;
    }
}
