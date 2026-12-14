//! `aioverload-app`: the AiOverload control-plane artifact (ADR-0038 as
//! revised by ADR-0039).
//!
//! The crate owns **composition + cross-domain application orchestration**
//! (`use_cases::launch::LaunchDefinedAgent` over DBOS `=0.6.0`), with **no
//! duplication of domain invariants**:
//!
//! - IAM, launcher, Flow workflows, Factory workitems, official GitHub
//!   connector, presentation-only Portal and sandbox are hosted as
//!   **libraries**, keeping their own stores, migrations, guards and
//!   contracts;
//! - Story assignment/decision orchestration stays solely in
//!   `workitems::ops` (no `factory.rs`), and `aioverload-workflows` stays
//!   the only generic JSON workflow interpreter;
//! - the same artifact runs configurable `api` and `worker` roles (both on
//!   locally; split `app-api` → `app-worker` hands worker effects off over
//!   the existing guarded, journaled JetStream command faces);
//! - per-module `passive` mode (the default) gates **all** background
//!   effects for safe M1–M2 store data protection;
//! - only this artifact holds runtime credentials (the local Docker
//!   backend behind `aioverload_sandbox::runtime::RuntimeBackend`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod flow;
pub mod openapi;
pub mod roles;
pub mod use_cases;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aioverload_connectors::bootstrap::GithubConnectorModule;
use aioverload_events::EventBus;
use aioverload_iam::guard::RouteContract;
use aioverload_iam_server::bootstrap::IamModule;
use aioverload_launcher::bootstrap::LauncherModule;
use aioverload_launcher::commands::JetStreamRunCommands;
use aioverload_launcher::harnesses::nats::IamProofMinter;
use aioverload_launcher::launch::RunCommandPort;
use aioverload_sandbox::bootstrap::SandboxModule;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use aioverload_workflows::bootstrap::WorkflowsModule;
use aioverload_workflows::commands::{JetStreamWorkflowCommands, WorkflowCommandPort};
use aioverload_workflows::engine::Engine;
use aioverload_workflows::ops::Ops as WorkflowsOps;
use aioverload_workitems::bootstrap::WorkitemsModule;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::config::AppConfig;
use crate::roles::AppWorkers;
use crate::use_cases::launch::{LaunchDefinedAgent, LaunchEngineConfig};

/// The service name traces, events and audit carry.
pub const SERVICE: &str = "aioverload-app";

/// The composed control plane. Assembling an `App` performs only the store
/// connections/migrations and in-process contract syncs permitted by each
/// module's `passive`/`active` mode — background consumers, reconcilers and
/// GC/retention loops start separately through [`App::start_workers`] on the
/// `worker` role only.
pub struct App {
    config: AppConfig,
    iam: IamModule,
    launcher: LauncherModule,
    workflows: WorkflowsModule,
    workflows_engine: Engine,
    workflows_ops: Arc<WorkflowsOps>,
    workitems: WorkitemsModule,
    sandbox: SandboxModule,
    connectors: GithubConnectorModule,
    launch: Option<Arc<LaunchDefinedAgent>>,
    command_bus: EventBus,
}

impl App {
    /// Assembles every hosted library module over its existing per-domain
    /// store. No NATS consumer, reconciler or GC loop starts here; only a
    /// `worker` process with active workflows/launcher boots DBOS executors.
    ///
    /// # Errors
    ///
    /// Returns any config, contract-collision, store, bus, engine, Docker
    /// or guard error.
    pub async fn assemble(mut config: AppConfig) -> SharedResult<Self> {
        config.normalize();
        config.validate()?;
        // Validate every route contract and composite OpenAPI document up
        // front: a collision fails the boot before any store write.
        openapi::composite_doc()?;
        let iam_keys: BTreeSet<(String, String)> = aioverload_iam_server::openapi::contracts()?
            .into_iter()
            .map(|contract| (contract.method, contract.path))
            .collect();
        let extra_contracts: Vec<RouteContract> = openapi::all_route_contracts()?
            .into_iter()
            .filter(|contract| {
                !iam_keys.contains(&(contract.method.clone(), contract.path.clone()))
            })
            .collect();

        let iam_active = config.modules.iam.mode.is_active();
        let launcher_active = config.modules.launcher.mode.is_active();
        let workflows_active = config.modules.workflows.mode.is_active();
        let workitems_active = config.modules.workitems.mode.is_active();
        let sandbox_active = config.modules.sandbox.mode.is_active();
        let connectors_active = config.modules.connectors.mode.is_active();

        let iam = IamModule::assemble(config.iam.clone(), extra_contracts, iam_active).await?;
        let sandbox = if config.roles.worker {
            SandboxModule::assemble(config.sandbox.clone(), sandbox_active).await?
        } else {
            SandboxModule::assemble_api(config.sandbox.clone(), sandbox_active).await?
        };
        let launcher = LauncherModule::assemble(config.launcher.clone(), launcher_active).await?;

        let (workflows, workflows_engine) = if config.roles.worker && workflows_active {
            WorkflowsModule::assemble_worker(config.workflows.clone()).await?
        } else {
            WorkflowsModule::assemble_api(config.workflows.clone(), workflows_active).await?
        };
        let workflows_ops = workflows.ops(workflows_engine.clone());
        let flow: Arc<dyn aioverload_workitems::start::FlowCommandPort> = if config.roles.api
            && config.roles.worker
            && workitems_active
            && workflows_active
        {
            let service_token =
                config.workflows.iam.service_token.clone().ok_or(
                    "workflows.iam.service_token is required for the co-located Flow port",
                )?;
            let (guard, handler) = workflows.command_pipeline(workflows_ops.clone())?;
            let minter = Arc::new(aioverload_workflows::commands::IamProofMinter::new(
                &config.workflows.guard.iam_url,
                service_token.clone(),
            )?);
            Arc::new(flow::LocalFlowCommands::new(
                guard,
                handler,
                minter,
                service_token,
            ))
        } else {
            WorkitemsModule::jetstream_flow(&config.workitems, &workflows.bus, workitems_active)?
        };
        let workitems =
            WorkitemsModule::assemble(config.workitems.clone(), workitems_active, flow).await?;
        let connectors =
            GithubConnectorModule::assemble(config.github.clone(), connectors_active).await?;

        let command_bus = launcher.bus.clone();
        let launch = if config.roles.worker && launcher_active && workflows_active {
            let use_case = LaunchDefinedAgent::register(
                &LaunchEngineConfig {
                    app_name: config.engine.app_name.clone(),
                    app_version: config.engine.app_version.clone(),
                    database_url: config.workflows.db.url.clone(),
                    replica: config.launcher.replica.clone(),
                },
                launcher.launcher.clone(),
            )?;
            use_case.launch_executor().await?;
            tracing::info!(
                app_name = %config.engine.app_name,
                "the LaunchDefinedAgent DBOS executor is launched"
            );
            Some(Arc::new(use_case))
        } else {
            None
        };

        Ok(Self {
            config,
            iam,
            launcher,
            workflows,
            workflows_engine,
            workflows_ops,
            workitems,
            sandbox,
            connectors,
            launch,
            command_bus,
        })
    }

    /// The validated configuration this app booted with.
    #[must_use]
    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    /// The `LaunchDefinedAgent` process, present only when this process runs
    /// the `worker` role with active launcher and workflows modules.
    #[must_use]
    pub fn launch_defined_agent(&self) -> Option<Arc<LaunchDefinedAgent>> {
        self.launch.clone()
    }

    /// The workflows engine handle (an executor on `worker`, a non-executing
    /// read client or disabled handle on `api`-only/passive).
    #[must_use]
    pub fn workflows_engine(&self) -> &Engine {
        &self.workflows_engine
    }

    /// Arms every active module's background workers. Starts nothing when
    /// the `worker` role is disabled or every module is `passive`.
    ///
    /// # Errors
    ///
    /// Returns an error when a consumer or reconciler cannot start.
    pub async fn start_workers(&self) -> SharedResult<AppWorkers> {
        let mut workers = AppWorkers::default();
        if !self.config.roles.worker {
            return Ok(workers);
        }
        let launch_port: Arc<dyn RunCommandPort> = match &self.launch {
            Some(launch) => launch.clone(),
            None => Arc::new(self.launcher.launcher.clone()),
        };

        if self.config.modules.connectors.mode.is_active() {
            workers.connectors = Some(self.connectors.start_workers().await?);
        }
        if self.config.modules.workitems.mode.is_active() {
            workers.workitems = Some(self.workitems.start_workers().await?);
        }
        if self.config.modules.workflows.mode.is_active() {
            workers.workflows_command = self
                .workflows
                .start_command_consumer(self.workflows_ops.clone())
                .await?;
        }
        if self.config.modules.launcher.mode.is_active() {
            workers.launcher = Some(self.launcher.start_workers(launch_port).await?);
        }
        if self.config.modules.sandbox.mode.is_active() {
            workers.sandbox = Some(self.sandbox.start_workers().await?);
        }
        if self.config.modules.iam.mode.is_active() {
            workers.iam = Some(self.iam.start_workers().await?);
        }
        Ok(workers)
    }

    /// The composed HTTP router for the `api` role: the public composite
    /// `/healthz`, `/openapi.json` and `/v0/openapi/{module}`, every hosted
    /// module's guarded `/v0` routes (or read-only routes when `passive`),
    /// the GitHub webhook ingress and the presentation-only Portal assets.
    ///
    /// # Errors
    ///
    /// Returns an error when a module router or the composite document fails.
    pub fn router(&self) -> SharedResult<Router> {
        let openapi_json = Arc::new(openapi::composite_doc()?);
        let pools = self.health_pools();
        let bus = self.command_bus.clone();
        let infra = Router::new()
            .route(
                "/healthz",
                get(move || {
                    let pools = pools.clone();
                    let bus = bus.clone();
                    async move { healthz(pools, bus).await }
                }),
            )
            .route(
                "/openapi.json",
                get(move || {
                    let doc = openapi_json.clone();
                    async move { Json((*doc).clone()) }
                }),
            )
            .route("/v0/openapi/{module}", get(serve_module_openapi));
        let infra = aioverload_shared::http::instrument_requests(infra);

        let iam_active = self.config.modules.iam.mode.is_active();
        let launcher_active = self.config.modules.launcher.mode.is_active();
        let workflows_active = self.config.modules.workflows.mode.is_active();
        let workitems_active = self.config.modules.workitems.mode.is_active();
        let sandbox_active = self.config.modules.sandbox.mode.is_active();
        let connectors_active = self.config.modules.connectors.mode.is_active();

        let direct_launcher: Arc<dyn RunCommandPort> = Arc::new(self.launcher.launcher.clone());
        let run_commands: Arc<dyn RunCommandPort> = if !launcher_active {
            direct_launcher
        } else if let Some(launch) = &self.launch {
            launch.clone()
        } else {
            self.jetstream_run_commands()?
        };
        let direct_flow: Arc<dyn WorkflowCommandPort> = self.workflows_ops.clone();
        let flow_commands: Arc<dyn WorkflowCommandPort> =
            if !workflows_active || self.config.roles.worker {
                direct_flow
            } else {
                self.jetstream_workflow_commands()?
            };
        let sandbox_router = if !self.config.roles.worker {
            self.sandbox.api_router(!sandbox_active)?
        } else {
            self.sandbox.router(!sandbox_active)
        };

        Ok(infra
            .merge(self.iam.router(!iam_active)?)
            .merge(self.launcher.router(!launcher_active, run_commands))
            .merge(self.workflows.router(
                self.workflows_ops.clone(),
                !workflows_active,
                flow_commands,
            ))
            .merge(self.workitems.router(!workitems_active))
            .merge(sandbox_router)
            .merge(self.connectors.router(!connectors_active)?)
            .merge(aioverload_portal::router()))
    }

    /// The private `app-worker` HTTP router (used when the process runs
    /// `worker` without `api`): only the public health probe and the
    /// guarded sandbox HTTP exception routes backed by the worker's Docker
    /// runtime — no Portal, no other domain routes, no DBOS or consumers
    /// on the HTTP task.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox module is passive (no worker
    /// runtime face exists for a passive module).
    pub fn worker_router(&self) -> SharedResult<Router> {
        if !self.config.roles.worker || !self.config.modules.sandbox.mode.is_active() {
            return Err(
                "the private worker HTTP face requires the worker role and an active sandbox module"
                    .into(),
            );
        }
        let pools = vec![self.sandbox.store.pool().clone()];
        let bus = self.command_bus.clone();
        let infra = Router::new().route(
            "/healthz",
            get(move || {
                let pools = pools.clone();
                let bus = bus.clone();
                async move { healthz(pools, bus).await }
            }),
        );
        Ok(infra.merge(self.sandbox.worker_router()))
    }

    /// Serves the `api` router on `listener` with `ConnectInfo` (required by
    /// IAM's rate-limited token exchange) until `shutdown` resolves, then
    /// drains workers and DBOS executors cleanly.
    ///
    /// # Errors
    ///
    /// Returns an error when the HTTP server fails.
    pub async fn serve<F>(self, listener: tokio::net::TcpListener, shutdown: F) -> SharedResult<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let router = self.router()?;
        let workers = self.start_workers().await?;
        let addr = listener.local_addr()?;
        tracing::info!(%addr, roles = ?self.config.roles, "the control plane is serving");
        let result = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| format!("the control-plane HTTP server failed: {e}"));
        self.shutdown(workers).await;
        Ok(result?)
    }

    /// Drains workers, outbox relays and DBOS executors cleanly.
    pub async fn shutdown(mut self, workers: AppWorkers) {
        workers.shutdown().await;
        self.workflows.shutdown_workers().await;
        if let Some(launch) = &self.launch {
            launch.shutdown().await;
        }
        self.workflows_engine.shutdown().await;
    }

    fn health_pools(&self) -> Vec<sqlx::PgPool> {
        vec![
            self.iam.state.store.pool().clone(),
            self.launcher.store.pool().clone(),
            self.workflows.store.pool().clone(),
            self.workitems.store.pool().clone(),
            self.sandbox.store.pool().clone(),
            self.connectors.store.pool().clone(),
        ]
    }

    fn proof_minter(&self) -> SharedResult<Arc<IamProofMinter>> {
        let token = self
            .config
            .launcher
            .sandbox
            .service_token
            .clone()
            .ok_or("launcher.sandbox.service_token is required for split api handoff")?;
        Ok(Arc::new(IamProofMinter::new(
            &self.config.launcher.iam.url,
            token,
        )?))
    }

    fn jetstream_run_commands(&self) -> SharedResult<Arc<dyn RunCommandPort>> {
        let bound = Duration::from_millis(self.config.command_timeout_ms);
        Ok(Arc::new(JetStreamRunCommands::new(
            self.command_bus.clone(),
            self.proof_minter()?,
            &self.config.launcher.iam.url,
            SERVICE,
            bound,
        )))
    }

    fn jetstream_workflow_commands(&self) -> SharedResult<Arc<dyn WorkflowCommandPort>> {
        let bound = Duration::from_millis(self.config.command_timeout_ms);
        Ok(Arc::new(JetStreamWorkflowCommands::new(
            self.command_bus.clone(),
            self.proof_minter()?,
            &self.config.workflows.guard.iam_url,
            SERVICE,
            bound,
        )))
    }
}

async fn healthz(pools: Vec<sqlx::PgPool>, bus: EventBus) -> Response {
    for pool in &pools {
        if sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(pool)
            .await
            .is_err()
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "degraded" })),
            )
                .into_response();
        }
    }
    if !bus.is_connected() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "degraded" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
}

async fn serve_module_openapi(Path(module): Path<String>) -> Response {
    match openapi::module_doc(&module) {
        Ok(Some(doc)) => Json(doc).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("no hosted module `{module}`") })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}
