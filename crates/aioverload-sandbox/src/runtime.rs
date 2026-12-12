//! The backend-neutral runtime seam (ADR-0039 §6): a [`RuntimeSpec`] names
//! one environment to realize (the declarative [`Manifest`], its creator and
//! an optional caller-chosen id), and [`RuntimeBackend`] realizes it.
//!
//! [`DockerRuntime`] wraps the existing bollard [`Orchestrator`] for local
//! Docker/Podman engines; all engine types and orchestration details stay
//! behind the port. Kubernetes per-run Pods arrive in M6 with no Kubernetes
//! dependency selected now.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use aioverload_iam::{ResourceAttributes, SharedResult};
use uuid::Uuid;

use crate::exec::ExecOutcome;
use crate::manifest::Manifest;
use crate::orchestrator::{EnvRecord, EnvSummary, Orchestrator};
use crate::services::ServiceCatalog;
use crate::toolsets::{ToolsetCatalog, ToolsetEntry};

/// A boxed, sendable future — the object-safe async signature of the port.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One backend-neutral environment realization request.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeSpec {
    /// The declarative environment manifest: toolsets, attached services,
    /// limits, network policy and the optional bridge sidecar.
    pub manifest: Manifest,
    /// The verified principal creating the environment (the ownership label).
    pub creator: Uuid,
    /// The caller-chosen environment id for get-or-create; absent, the
    /// backend generates one.
    pub env_id: Option<Uuid>,
}

impl RuntimeSpec {
    /// A plain creation spec for `manifest` owned by `creator`.
    #[must_use]
    pub fn new(manifest: Manifest, creator: Uuid) -> Self {
        Self {
            manifest,
            creator,
            env_id: None,
        }
    }

    /// Binds a caller-chosen environment id (idempotent get-or-create).
    #[must_use]
    pub fn with_env_id(mut self, env_id: Uuid) -> Self {
        self.env_id = Some(env_id);
        self
    }

    /// Validates the manifest up front, before any engine call.
    ///
    /// # Errors
    ///
    /// Returns the manifest validation error.
    pub fn validate(&self) -> SharedResult<()> {
        self.manifest.validate()
    }
}

/// The runtime port over agent environments: create, inspect, exec and
/// destroy, plus the label-based ownership lookup and garbage sweep.
///
/// Object-safe so the control plane holds `Arc<dyn RuntimeBackend>` and
/// only the process hosting the backend ever touches engine credentials.
pub trait RuntimeBackend: Send + Sync {
    /// Creates (or gets, when `spec.env_id` is set) an environment.
    ///
    /// # Errors
    ///
    /// Returns a validation, planning or engine error.
    fn create_env<'a>(&'a self, spec: &'a RuntimeSpec) -> BoxFuture<'a, SharedResult<EnvRecord>>;

    /// Lists every managed environment from the backend's labels.
    ///
    /// # Errors
    ///
    /// Returns an engine error.
    fn list_envs<'a>(&'a self) -> BoxFuture<'a, SharedResult<Vec<EnvSummary>>>;

    /// Inspects one environment.
    ///
    /// # Errors
    ///
    /// Returns a not-found or engine error.
    fn inspect_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<EnvRecord>>;

    /// Whether an environment's network exists on the backend.
    ///
    /// # Errors
    ///
    /// Returns an engine error.
    fn env_exists<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<bool>>;

    /// Destroys an environment's containers, networks and volumes.
    ///
    /// # Errors
    ///
    /// Returns a not-found or engine error.
    fn destroy_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<()>>;

    /// Runs one collected command in the environment's primary container.
    ///
    /// # Errors
    ///
    /// Returns an unknown-environment or exec error.
    fn exec<'a>(
        &'a self,
        env_id: Uuid,
        cmd: Vec<String>,
    ) -> BoxFuture<'a, SharedResult<ExecOutcome>>;

    /// Destroys managed environments older than `older_than`.
    ///
    /// # Errors
    ///
    /// Returns an engine error.
    fn gc_sweep<'a>(&'a self, older_than: Duration) -> BoxFuture<'a, SharedResult<Vec<Uuid>>>;

    /// The toolset catalog entries this backend resolves against.
    fn toolsets(&self) -> Vec<ToolsetEntry>;

    /// Resolves the ownership attributes of one resource kind/id.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported kind or an engine failure.
    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<ResourceAttributes>>>;
}

/// The local Docker/Podman [`RuntimeBackend`] over the bollard
/// [`Orchestrator`].
#[derive(Clone)]
pub struct DockerRuntime {
    orchestrator: Orchestrator,
}

impl DockerRuntime {
    /// Connects to the local container engine and negotiates its API version.
    ///
    /// # Errors
    ///
    /// Returns an error when no engine is reachable.
    pub async fn connect(toolsets: ToolsetCatalog, services: ServiceCatalog) -> SharedResult<Self> {
        Ok(Self {
            orchestrator: Orchestrator::connect(toolsets, services).await?,
        })
    }

    /// Wraps an already-connected orchestrator.
    #[must_use]
    pub fn new(orchestrator: Orchestrator) -> Self {
        Self { orchestrator }
    }

    /// The underlying Docker orchestrator, for the streaming exec and
    /// idempotence layers of the sandbox module.
    #[must_use]
    pub fn orchestrator(&self) -> &Orchestrator {
        &self.orchestrator
    }

    /// Unwraps into the orchestrator.
    #[must_use]
    pub fn into_orchestrator(self) -> Orchestrator {
        self.orchestrator
    }
}

impl RuntimeBackend for DockerRuntime {
    fn create_env<'a>(&'a self, spec: &'a RuntimeSpec) -> BoxFuture<'a, SharedResult<EnvRecord>> {
        RuntimeBackend::create_env(&self.orchestrator, spec)
    }

    fn list_envs<'a>(&'a self) -> BoxFuture<'a, SharedResult<Vec<EnvSummary>>> {
        Box::pin(self.orchestrator.list_envs())
    }

    fn inspect_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<EnvRecord>> {
        Box::pin(self.orchestrator.inspect_env(env_id))
    }

    fn env_exists<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<bool>> {
        Box::pin(self.orchestrator.env_exists(env_id))
    }

    fn destroy_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(self.orchestrator.destroy_env(env_id))
    }

    fn exec<'a>(
        &'a self,
        env_id: Uuid,
        cmd: Vec<String>,
    ) -> BoxFuture<'a, SharedResult<ExecOutcome>> {
        Box::pin(self.orchestrator.exec_cmd(env_id, cmd))
    }

    fn gc_sweep<'a>(&'a self, older_than: Duration) -> BoxFuture<'a, SharedResult<Vec<Uuid>>> {
        Box::pin(self.orchestrator.gc_sweep(older_than))
    }

    fn toolsets(&self) -> Vec<ToolsetEntry> {
        self.orchestrator.catalogs().0.entries().to_vec()
    }

    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<ResourceAttributes>>> {
        aioverload_iam::AttributeResolver::resolve(&self.orchestrator, kind, id)
    }
}

impl RuntimeBackend for Orchestrator {
    fn create_env<'a>(&'a self, spec: &'a RuntimeSpec) -> BoxFuture<'a, SharedResult<EnvRecord>> {
        Box::pin(async move {
            spec.validate()?;
            match spec.env_id {
                Some(env_id) => {
                    self.create_env_with_id(&spec.manifest, spec.creator, env_id)
                        .await
                }
                None => self.create_env(&spec.manifest, spec.creator).await,
            }
        })
    }

    fn list_envs<'a>(&'a self) -> BoxFuture<'a, SharedResult<Vec<EnvSummary>>> {
        Box::pin(async move { Orchestrator::list_envs(self).await })
    }

    fn inspect_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<EnvRecord>> {
        Box::pin(async move { Orchestrator::inspect_env(self, env_id).await })
    }

    fn env_exists<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<bool>> {
        Box::pin(async move { Orchestrator::env_exists(self, env_id).await })
    }

    fn destroy_env<'a>(&'a self, env_id: Uuid) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { Orchestrator::destroy_env(self, env_id).await })
    }

    fn exec<'a>(
        &'a self,
        env_id: Uuid,
        cmd: Vec<String>,
    ) -> BoxFuture<'a, SharedResult<ExecOutcome>> {
        Box::pin(self.exec_cmd(env_id, cmd))
    }

    fn gc_sweep<'a>(&'a self, older_than: Duration) -> BoxFuture<'a, SharedResult<Vec<Uuid>>> {
        Box::pin(async move { Orchestrator::gc_sweep(self, older_than).await })
    }

    fn toolsets(&self) -> Vec<ToolsetEntry> {
        self.catalogs().0.entries().to_vec()
    }

    fn resolve<'a>(
        &'a self,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SharedResult<Option<ResourceAttributes>>> {
        aioverload_iam::AttributeResolver::resolve(self, kind, id)
    }
}

impl Orchestrator {
    /// The backend-neutral spec creation entry point: validates the spec and
    /// materializes it through the Docker orchestrator.
    ///
    /// # Errors
    ///
    /// Returns a validation, planning or engine error.
    pub async fn create_from_spec(&self, spec: &RuntimeSpec) -> SharedResult<EnvRecord> {
        <Self as RuntimeBackend>::create_env(self, spec).await
    }

    /// Runs one collected command in the environment's primary container.
    ///
    /// # Errors
    ///
    /// Returns an unknown-environment or exec error.
    pub async fn exec_cmd(&self, env_id: Uuid, cmd: Vec<String>) -> SharedResult<ExecOutcome> {
        self.engine().await?;
        let container = self.primary_container(env_id).await?;
        self.exec().run_collect(&container, cmd).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bollard::Docker;

    use super::*;
    use crate::manifest::{NetworkPolicy, ResourceLimits};

    fn offline_orchestrator() -> Orchestrator {
        let docker =
            Docker::connect_with_http("http://127.0.0.1:1", 5, bollard::API_DEFAULT_VERSION)
                .expect("an offline test client builds without dialing");
        Orchestrator::with_docker(
            docker,
            ToolsetCatalog::builtins(),
            ServiceCatalog::builtins(),
        )
    }

    fn manifest() -> Manifest {
        Manifest {
            name: "runtime-demo".into(),
            owner: "launcher".into(),
            toolsets: vec!["shell".into()],
            toolset_env: BTreeMap::new(),
            services: Vec::new(),
            limits: ResourceLimits::default(),
            network: NetworkPolicy::default(),
            bridge: None,
        }
    }

    #[test]
    fn a_runtime_spec_validates_before_touching_the_engine() {
        let creator = Uuid::now_v7();
        let valid = RuntimeSpec::new(manifest(), creator).with_env_id(Uuid::now_v7());
        assert!(valid.validate().is_ok());

        let mut bad_name = manifest();
        bad_name.name = "Bad_Name".into();
        assert!(RuntimeSpec::new(bad_name, creator).validate().is_err());

        let mut egress = manifest();
        egress.network.allowed_hosts = vec!["example.com".into()];
        let runtime: std::sync::Arc<dyn RuntimeBackend> =
            std::sync::Arc::new(DockerRuntime::new(offline_orchestrator()));
        let spec = RuntimeSpec::new(egress, creator);
        let error = futures::executor::block_on(runtime.create_env(&spec)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("selective egress is not implemented"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn docker_backend_rejects_unknown_catalog_ids_without_dialing() {
        let runtime = DockerRuntime::new(offline_orchestrator());
        let mut unknown = manifest();
        unknown.toolsets = vec!["no-such-toolset".into()];
        let error = runtime
            .create_env(&RuntimeSpec::new(unknown, Uuid::now_v7()))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no-such-toolset"), "{error}");
        assert_eq!(
            runtime.toolsets().len(),
            ToolsetCatalog::builtins().entries().len()
        );
    }

    #[tokio::test]
    async fn engine_failures_stay_behind_the_port() {
        let docker =
            Docker::connect_with_http("http://127.0.0.1:1", 2, bollard::API_DEFAULT_VERSION)
                .expect("an offline test client builds");
        let orchestrator = Orchestrator::with_docker(
            docker,
            ToolsetCatalog::builtins(),
            ServiceCatalog::builtins(),
        );
        let runtime: std::sync::Arc<dyn RuntimeBackend> =
            std::sync::Arc::new(DockerRuntime::new(orchestrator));
        assert!(runtime.list_envs().await.is_err());
        assert!(
            runtime
                .exec(Uuid::now_v7(), vec!["true".into()])
                .await
                .is_err()
        );
    }
}
