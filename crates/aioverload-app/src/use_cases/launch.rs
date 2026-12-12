//! `LaunchDefinedAgent` (ADR-0039 §1, §8 M1): the control plane's typed,
//! durable cross-domain launch process over DBOS `=0.6.0`.
//!
//! The workflow id is the deterministic `run_id`. Its two steps:
//!
//! 1. `resolve` — validates the request and resolves the harness/profile
//!    catalog, deriving and validating the backend-neutral
//!    [`RuntimeSpec`] **before** any environment is created;
//! 2. `launch` — invokes the launcher's existing journaled pipeline with the
//!    same `run_id` and the app's service credential as the pipeline
//!    credential (no caller bearer token is ever persisted in DBOS), while
//!    the verified human from IAM's signed command proof stays the run owner
//!    (`owner_id`). The launcher's own journal replays or adopts an existing
//!    run on any DBOS retry or recovery, so one workflow id yields at most
//!    one delegation, one environment and one harness session.
//!
//! Only the `worker` role calls [`LaunchDefinedAgent::launch_executor`]; a
//! split `app-api` never launches a DBOS executor and hands off over the
//! guarded, journaled JetStream launcher command face instead, minting the
//! per-call IAM command proof from the human's in-memory bearer. On the
//! co-located HTTP face, `RunCommandPort::create` receives that in-memory
//! bearer and drives the launcher's normal get-or-create path directly, so
//! caller-owned environment/delegation legs and `AgentDeployment` behave
//! exactly as on the standalone HTTP face.

use std::fmt;
use std::time::Duration;

use aioverload_launcher::config::profile_manifest;
use aioverload_launcher::launch::{
    BoxFuture, CommandError, LaunchRequest, Launcher, OpOutcome, RunCommandPort,
};
use aioverload_launcher::state::RunRecord;
use aioverload_sandbox::runtime::RuntimeSpec;
use aioverload_shared::SharedResult;
use aioverload_shared::replica::ReplicaConfig;
use aioverload_workflows::replicas::ExecutorLease;
use dbos::{
    DBOS, StartOptions, StepOptions, WorkflowIdReusePolicy, WorkflowRef,
    sysdb::types::WorkflowFilter,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The registered DBOS workflow name of the launch use case.
pub const LAUNCH_WORKFLOW_NAME: &str = "launch_defined_agent";

/// The DBOS system-database identity of the app's typed processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEngineConfig {
    /// The DBOS application name (distinct from `aioverload-workflows`).
    pub app_name: String,
    /// The application version — recovery is version-scoped.
    pub app_version: String,
    /// The Postgres URL hosting the `dbos` system schema.
    pub database_url: String,
    /// This worker's stable replica/DBOS executor identity and lease
    /// intervals (ADR-0039 §4).
    pub replica: ReplicaConfig,
}

/// The pinned input of one `LaunchDefinedAgent` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchDefinedAgentInput {
    /// The deterministic run id — also the DBOS workflow id and the launch
    /// journal's idempotency key.
    pub run_id: Uuid,
    /// The verified caller the run belongs to.
    pub caller_id: Uuid,
    /// The human the run is initiated for, when any.
    pub initiator_id: Option<Uuid>,
    /// The current launcher launch request.
    pub request: LaunchRequest,
}

/// The error category of a failed launch, preserved across DBOS checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchFailureKind {
    /// No such run.
    NotFound,
    /// Content conflict on the run id.
    Conflict,
    /// Another executor is creating the run right now.
    InProgress,
    /// A pipeline phase failed.
    Failed,
    /// The request or catalog resolution is invalid (never retried).
    Invalid,
}

/// The durable error of `LaunchDefinedAgent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchFailure {
    /// The failure category.
    pub kind: LaunchFailureKind,
    /// The human-readable reason.
    pub message: String,
}

impl LaunchFailure {
    fn from_command(error: CommandError) -> Self {
        let kind = match error {
            CommandError::NotFound(_) => LaunchFailureKind::NotFound,
            CommandError::Conflict(_) => LaunchFailureKind::Conflict,
            CommandError::InProgress(_) => LaunchFailureKind::InProgress,
            CommandError::Failed(_) => LaunchFailureKind::Failed,
            CommandError::Invalid(_) => LaunchFailureKind::Invalid,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: LaunchFailureKind::Invalid,
            message: message.into(),
        }
    }

    fn into_command(self) -> CommandError {
        match self.kind {
            LaunchFailureKind::NotFound => CommandError::NotFound(self.message),
            LaunchFailureKind::Conflict => CommandError::Conflict(self.message),
            LaunchFailureKind::InProgress => CommandError::InProgress(self.message),
            LaunchFailureKind::Failed => CommandError::Failed(self.message),
            LaunchFailureKind::Invalid => CommandError::Invalid(self.message),
        }
    }
}

impl fmt::Display for LaunchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LaunchFailure {}

/// The journaled output of one `LaunchDefinedAgent` execution: whether the
/// launcher's own command journal performed the create (`true`) or replayed
/// an already-completed create (`false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchOutput {
    /// Whether this launch executed the pipeline rather than replaying it.
    pub executed: bool,
}

/// The typed reference to the registered `LaunchDefinedAgent` workflow.
pub type LaunchWorkflowRef = WorkflowRef<LaunchDefinedAgentInput, LaunchOutput, LaunchFailure>;

/// The application's launch use case: registered on the app's own DBOS
/// instance (`app_name = "aioverload-app"`), never launched on `app-api`.
pub struct LaunchDefinedAgent {
    dbos: DBOS,
    workflow: LaunchWorkflowRef,
    launcher: Launcher,
    database_url: String,
    app_version: String,
    replica: ReplicaConfig,
    lease: tokio::sync::Mutex<Option<std::sync::Arc<ExecutorLease>>>,
}

impl LaunchDefinedAgent {
    /// Registers `LaunchDefinedAgent` on a new, unlaunched DBOS instance.
    /// Call [`LaunchDefinedAgent::launch_executor`] only on the `worker`
    /// role.
    ///
    /// # Errors
    ///
    /// Returns an error when workflow registration fails.
    pub fn register(config: &LaunchEngineConfig, launcher: Launcher) -> SharedResult<Self> {
        config.replica.validate()?;
        let mut dbos_config = dbos::Config::new(&config.app_name, &config.database_url);
        dbos_config.app_version = Some(config.app_version.clone());
        dbos_config.executor_id = Some(config.replica.id.clone());
        let dbos = DBOS::new(dbos_config);
        let registered_launcher = launcher.clone();
        let workflow = dbos
            .register_workflow(
                LAUNCH_WORKFLOW_NAME,
                move |input: LaunchDefinedAgentInput| {
                    let launcher = registered_launcher.clone();
                    async move { run_launch(input, launcher).await }
                },
            )
            .map_err(|e| format!("failed to register `{LAUNCH_WORKFLOW_NAME}`: {e}"))?;
        Ok(Self {
            dbos,
            workflow,
            launcher,
            database_url: config.database_url.clone(),
            app_version: config.app_version.clone(),
            replica: config.replica.clone(),
            lease: tokio::sync::Mutex::new(None),
        })
    }

    /// Launches the DBOS executor: claims the stable `(app_name, replica.id)`
    /// executor lease BEFORE `DBOS::launch()` (so recovery only re-enqueues
    /// a dead predecessor's rows), launches, and arms the dead-executor
    /// recovery sweep. Worker role only — never called by an `api`-only
    /// process.
    ///
    /// # Errors
    ///
    /// Returns the lease-claim or DBOS launch error.
    pub async fn launch_executor(&self) -> SharedResult<()> {
        let pool = aioverload_workflows::store::connect(&self.database_url).await?;
        aioverload_workflows::store::migrate(&pool).await?;
        let lease =
            ExecutorLease::acquire(&pool, self.dbos.config().app_name.as_str(), &self.replica)
                .await?;
        if let Err(error) = self.dbos.launch().await {
            lease.shutdown().await;
            return Err(format!("failed to launch the app DBOS executor: {error}").into());
        }
        if let Err(error) = lease
            .start_recovery(
                &self.database_url,
                &self.app_version,
                self.replica.heartbeat_interval(),
            )
            .await
        {
            self.dbos.shutdown().await;
            lease.shutdown().await;
            return Err(error);
        }
        *self.lease.lock().await = Some(lease);
        Ok(())
    }

    /// Whether the DBOS executor is running in this process.
    #[must_use]
    pub fn is_executor(&self) -> bool {
        self.dbos.is_launched()
    }

    /// Drains the DBOS executor at shutdown and releases its executor lease.
    pub async fn shutdown(&self) {
        self.dbos.shutdown().await;
        if let Some(lease) = self.lease.lock().await.take() {
            lease.shutdown().await;
        }
    }

    /// Starts the launch workflow under `run_id` and awaits its terminal
    /// outcome, returning the **current** run record from the launcher's
    /// store. A fresh execution is `Executed` (`201`); joining an existing
    /// workflow or replaying the launcher's journal is `Replayed` (`200`).
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Conflict`] when `run_id` already names a
    /// different launch input (checked against DBOS's recorded input, never
    /// a racy pre-check), or the launcher's command error on failure.
    pub async fn launch(
        &self,
        caller_id: Uuid,
        initiator_id: Option<Uuid>,
        request: &LaunchRequest,
    ) -> Result<OpOutcome<RunRecord>, CommandError> {
        let run_id = request.run_id.unwrap_or_else(Uuid::now_v7);
        let mut request = request.clone();
        request.run_id = Some(run_id);
        let input = LaunchDefinedAgentInput {
            run_id,
            caller_id,
            initiator_id,
            request,
        };
        let workflow_id = run_id.to_string();
        let started = self
            .workflow
            .start_with(
                input.clone(),
                StartOptions {
                    workflow_id: Some(&workflow_id),
                    workflow_id_reuse_policy: WorkflowIdReusePolicy::Reject,
                    ..Default::default()
                },
            )
            .await;
        let (handle, created) = match started {
            Ok(handle) => {
                self.ensure_recorded_input(&workflow_id, &input).await?;
                (handle, true)
            }
            Err(error) if is_workflow_in_use(&error) => {
                self.ensure_recorded_input(&workflow_id, &input).await?;
                let handle = self
                    .dbos
                    .retrieve_workflow::<LaunchOutput, LaunchFailure>(&workflow_id)
                    .map_err(|e| {
                        CommandError::Failed(format!("failed to join the launch process: {e}"))
                    })?;
                (handle, false)
            }
            Err(other) => {
                return Err(CommandError::Failed(format!(
                    "failed to start the launch process: {other}"
                )));
            }
        };
        let output = handle.result().await.map_err(|e| match e {
            dbos::Error::Application(failure) => failure.into_command(),
            other => CommandError::Failed(format!("the launch process failed: {other}")),
        })?;
        let run = self
            .launcher
            .store
            .run(run_id)
            .await
            .map_err(|e| CommandError::Failed(format!("failed to read the launched run: {e}")))?
            .ok_or_else(|| {
                CommandError::Failed(format!("the completed launch of {run_id} recorded no run"))
            })?;
        if created && output.executed {
            Ok(OpOutcome::Executed(run))
        } else {
            Ok(OpOutcome::Replayed(run))
        }
    }

    /// Reads back the workflow input DBOS actually stored under `workflow_id`
    /// and requires it to equal the full non-secret requested input.
    async fn ensure_recorded_input(
        &self,
        workflow_id: &str,
        expected: &LaunchDefinedAgentInput,
    ) -> Result<(), CommandError> {
        let recorded = self
            .dbos
            .list_workflows(&WorkflowFilter {
                workflow_ids: vec![workflow_id],
                ..Default::default()
            })
            .await
            .map_err(|e| CommandError::Failed(format!("failed to read the launch process: {e}")))?
            .into_iter()
            .next()
            .and_then(|record| record.input)
            .ok_or_else(|| {
                CommandError::Conflict(format!(
                    "the run id {workflow_id} is already in use by another workflow"
                ))
            })?;
        let prior: LaunchDefinedAgentInput = serde_json::from_str(&recorded).map_err(|e| {
            CommandError::Failed(format!("the recorded launch input does not parse: {e}"))
        })?;
        if &prior != expected {
            return Err(CommandError::Conflict(format!(
                "the run id {workflow_id} already exists with a different request"
            )));
        }
        Ok(())
    }
}

impl RunCommandPort for LaunchDefinedAgent {
    fn create<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        caller_id: Uuid,
        initiator_id: Option<Uuid>,
        request: &'a LaunchRequest,
    ) -> BoxFuture<'a, Result<OpOutcome<RunRecord>, CommandError>> {
        Box::pin(async move {
            match caller_token {
                // Co-located HTTP: drive the launcher's normal journaled
                // get-or-create path with the caller's in-memory bearer, so
                // the delegation, environment ownership and AgentDeployment
                // stay caller-owned. The bearer is never persisted.
                Some(bearer) => {
                    self.launcher
                        .launch(bearer, caller_id, request, initiator_id)
                        .await
                }
                // Split worker (verified NATS command): the human principal
                // came from IAM's signed proof; no bearer crossed the bus,
                // so the durable DBOS process drives the service pipeline
                // credential while keeping that human as the run owner.
                None => self.launch(caller_id, initiator_id, request).await,
            }
        })
    }

    fn stop<'a>(
        &'a self,
        caller_token: Option<&'a str>,
        _caller_id: Uuid,
        run_id: Uuid,
        command_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<OpOutcome<RunRecord>, CommandError>> {
        Box::pin(async move { self.launcher.stop(run_id, command_id, caller_token).await })
    }
}

fn is_workflow_in_use<E>(error: &dbos::Error<E>) -> bool {
    matches!(
        error,
        dbos::Error::SystemDatabase(
            dbos::sysdb::Error::WorkflowIdInUse { .. }
                | dbos::sysdb::Error::ConflictingWorkflow { .. }
        )
    )
}

async fn run_launch(
    input: LaunchDefinedAgentInput,
    launcher: Launcher,
) -> dbos::Result<LaunchOutput, LaunchFailure> {
    let LaunchDefinedAgentInput {
        run_id,
        caller_id,
        initiator_id,
        mut request,
    } = input;

    dbos::step("resolve", || {
        let launcher = launcher.clone();
        let request = request.clone();
        async move {
            // shortcut: resolves against the launcher's current LaunchRequest
            // and harness/profile catalog; M4 replaces resolution with
            // pinned AgentDefinition + tool-registry snapshots.
            resolve_spec(&launcher, run_id, caller_id, &request)
                .map(|_| ())
                .map_err(|error| dbos::Error::Application(LaunchFailure::invalid(error)))
        }
    })
    .await?;

    request.run_id = Some(run_id);
    let service_token = launcher
        .config
        .sandbox
        .service_token
        .clone()
        .ok_or_else(|| {
            dbos::Error::Application(LaunchFailure::invalid(
                "sandbox.service_token is required to drive LaunchDefinedAgent",
            ))
        })?;
    let options = StepOptions::<LaunchFailure> {
        max_attempts: 3,
        interval: Duration::from_secs(1),
        backoff_rate: 2.0,
        max_interval: Duration::from_secs(5),
        should_retry: Some(std::sync::Arc::new(|error| {
            matches!(
                error,
                dbos::Error::Application(LaunchFailure {
                    kind: LaunchFailureKind::Failed | LaunchFailureKind::InProgress,
                    ..
                })
            )
        })),
        ..Default::default()
    };
    dbos::step_with("launch", options, || {
        let launcher = launcher.clone();
        let service_token = service_token.clone();
        let request = request.clone();
        async move {
            launcher
                .launch(&service_token, caller_id, &request, initiator_id)
                .await
                .map(|outcome| LaunchOutput {
                    executed: outcome.was_executed(),
                })
                .map_err(|error| dbos::Error::Application(LaunchFailure::from_command(error)))
        }
    })
    .await
}

fn resolve_spec(
    launcher: &Launcher,
    run_id: Uuid,
    caller_id: Uuid,
    request: &LaunchRequest,
) -> Result<RuntimeSpec, String> {
    if request.prompt.trim().is_empty() {
        return Err("the prompt must not be empty".to_string());
    }
    request.workflow_coordinates()?;
    if request.deployment.is_some() {
        return Err(
            "AgentDeployment launches carry bridge credentials and are not supported on the DBOS LaunchDefinedAgent path"
                .to_string(),
        );
    }
    if let Some(workspace) = &request.workspace {
        workspace.validate()?;
    }
    let entry = launcher.registry.get(&request.harness).ok_or_else(|| {
        format!(
            "no harness `{}` in the catalog; GET /v0/harnesses lists them",
            request.harness
        )
    })?;
    let profile_key = request.profile.clone().unwrap_or_else(|| entry.id.clone());
    let profile = launcher.profiles.get(&profile_key).ok_or_else(|| {
        format!(
            "no launch profile `{profile_key}` for the harness `{}`",
            entry.id
        )
    })?;
    let manifest = profile_manifest(profile, run_id, caller_id)
        .map_err(|e| format!("the profile's manifest is invalid: {e}"))?;
    let spec = RuntimeSpec::new(manifest, caller_id);
    spec.validate()
        .map_err(|e| format!("the runtime spec is invalid: {e}"))?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aioverload_launcher::config::{CatalogConfig, HarnessProfile, LauncherConfig};
    use aioverload_launcher::launch::IamClient;
    use aioverload_launcher::state::Store;
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn failure_kinds_roundtrip_through_command_errors() {
        for error in [
            CommandError::NotFound("missing".into()),
            CommandError::Conflict("conflict".into()),
            CommandError::InProgress("busy".into()),
            CommandError::Failed("boom".into()),
            CommandError::Invalid("bad".into()),
        ] {
            let failure = LaunchFailure::from_command(error.clone());
            let encoded = serde_json::to_string(&failure).expect("serializes");
            let decoded: LaunchFailure = serde_json::from_str(&encoded).expect("deserializes");
            assert_eq!(decoded.into_command(), error);
        }
    }

    #[tokio::test]
    async fn resolve_fails_closed_before_any_engine_or_network_call() {
        let mut config = LauncherConfig {
            catalog: CatalogConfig {
                file: Some(PathBuf::from(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../aioverload-launcher/catalog/harnesses.toml"
                ))),
                ..Default::default()
            },
            ..Default::default()
        };
        let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)
            .expect("the committed catalog loads");
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            "ours".to_string(),
            HarnessProfile {
                manifest: aioverload_launcher::config::ProfileManifest {
                    toolsets: vec!["shell".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        config.profiles = profiles;
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/unused")
            .expect("lazy pool does not dial");
        let store = Store::new(pool);
        let iam = IamClient::new(
            "http://127.0.0.1:1",
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .expect("client builds");
        let launcher = Launcher::new(
            store,
            iam,
            registry,
            Arc::new(config),
            aioverload_launcher::launch::LauncherEvents::disabled(),
            None,
        );

        let unknown_harness = LaunchRequest {
            harness: "no-such-harness".into(),
            prompt: "hello".into(),
            profile: None,
            run_id: None,
            workspace: None,
            deployment: None,
            job_id: None,
            workflow_execution_id: None,
            step_execution_id: None,
        };
        let error =
            resolve_spec(&launcher, Uuid::now_v7(), Uuid::now_v7(), &unknown_harness).unwrap_err();
        assert!(error.contains("no harness `no-such-harness`"), "{error}");

        let unknown_profile = LaunchRequest {
            harness: "ours".into(),
            profile: Some("no-such-profile".into()),
            ..unknown_harness.clone()
        };
        let error =
            resolve_spec(&launcher, Uuid::now_v7(), Uuid::now_v7(), &unknown_profile).unwrap_err();
        assert!(
            error.contains("no launch profile `no-such-profile`"),
            "{error}"
        );

        let deployment = LaunchRequest {
            harness: "ours".into(),
            profile: Some("ours".into()),
            deployment: Some(aioverload_launcher::deployment::DeploymentSpec {
                shape: aioverload_launcher::state::DeploymentShape::D1,
                delegation_id: None,
            }),
            ..unknown_harness.clone()
        };
        let error =
            resolve_spec(&launcher, Uuid::now_v7(), Uuid::now_v7(), &deployment).unwrap_err();
        assert!(
            error.contains("not supported on the DBOS LaunchDefinedAgent"),
            "{error}"
        );

        let valid = LaunchRequest {
            harness: "ours".into(),
            profile: Some("ours".into()),
            ..unknown_harness
        };
        let spec = resolve_spec(&launcher, Uuid::now_v7(), Uuid::now_v7(), &valid)
            .expect("the committed ours harness + shell profile resolves");
        assert_eq!(spec.manifest.toolsets, vec!["shell".to_string()]);
        assert!(spec.manifest.network.allowed_hosts.is_empty());
    }
}
