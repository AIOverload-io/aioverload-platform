//! The control-plane configuration (ADR-0038 §9, ADR-0039 §4).
//!
//! One artifact runs with configurable `api` and `worker` roles (both on by
//! default locally). Every hosted domain module has an explicit `passive` /
//! `active` switch — **default `passive`** for safe data protection while
//! another owner holds the store: a passive module mounts only its
//! explicitly read-only HTTP face (plus IAM's public token-exchange door)
//! and starts zero background writers, consumers, reconcilers, DBOS
//! executors or GC/retention loops.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use aioverload_shared::SharedResult;
use aioverload_shared::config::{ConfigRequest, load_with_env};
use serde::{Deserialize, Serialize};

use aioverload_connectors::github::config::GithubConnectorConfig;
use aioverload_iam_server::state::Config as IamConfig;
use aioverload_launcher::config::LauncherConfig;
use aioverload_sandbox::config::SandboxConfig;
use aioverload_workflows::config::WorkflowsConfig;
use aioverload_workitems::config::WorkitemsConfig;

/// Default bind address of the composed HTTP face.
pub const DEFAULT_BIND: &str = "127.0.0.1:8960";
/// Default DBOS application name of the app's typed processes.
pub const DEFAULT_APP_NAME: &str = "aioverload-app";
/// Default DBOS application version (recovery is version-scoped; DBOS
/// requires version names to be unique per application sharing a schema).
pub const DEFAULT_APP_VERSION: &str = "app-0.1.0";
/// Default bound on split `api` → `worker` command replies, in milliseconds.
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 30_000;

/// The per-module lifecycle mode (ADR-0038 §9). `passive` is the default
/// so booting the app against a store owned elsewhere can never mutate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ModuleMode {
    /// Read-only HTTP only; zero migrations, workers, reconcilers, DBOS
    /// executors, consumers, GC/retention or admin bootstrap writes.
    #[default]
    Passive,
    /// The app owns this domain's writes and (with the `worker` role) its
    /// background workers. Only safe on an isolated store or after the
    /// previous owner has fully drained and stopped (M2 cutover).
    Active,
}

impl ModuleMode {
    /// Whether this module is active in the app.
    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// One module's mode switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleToggle {
    /// `passive` (default) or `active`.
    pub mode: ModuleMode,
}

/// The per-module switches of every hosted domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesConfig {
    /// IAM (`iam-server`).
    pub iam: ModuleToggle,
    /// Agent launcher.
    pub launcher: ModuleToggle,
    /// Flow workflows interpreter.
    pub workflows: ModuleToggle,
    /// Factory workitems.
    pub workitems: ModuleToggle,
    /// Sandbox environments and the Docker runtime.
    pub sandbox: ModuleToggle,
    /// Official connectors (GitHub).
    pub connectors: ModuleToggle,
}

impl ModulesConfig {
    /// Sets every module to `mode` (a convenience for tests and cutover).
    #[must_use]
    pub fn all(mode: ModuleMode) -> Self {
        let toggle = ModuleToggle { mode };
        Self {
            iam: toggle,
            launcher: toggle,
            workflows: toggle,
            workitems: toggle,
            sandbox: toggle,
            connectors: toggle,
        }
    }

    /// Every `(module name, mode)` pair in stable order.
    #[must_use]
    pub fn entries(&self) -> [(&'static str, ModuleMode); 6] {
        [
            ("iam", self.iam.mode),
            ("launcher", self.launcher.mode),
            ("workflows", self.workflows.mode),
            ("workitems", self.workitems.mode),
            ("sandbox", self.sandbox.mode),
            ("connectors", self.connectors.mode),
        ]
    }
}

/// The roles enabled in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RolesConfig {
    /// Serve guarded HTTP `/v0` routes, Portal assets and public composite
    /// probes/docs, synchronous reads and local invariant writes. Never runs
    /// DBOS recovery/executors, consumers, reconcilers or GC/retention.
    pub api: bool,
    /// Run the DBOS application process and workflows interpreter executor,
    /// shared NATS durable consumers, reconcilers, retention/GC sweeps and
    /// the runtime controller.
    pub worker: bool,
}

impl Default for RolesConfig {
    fn default() -> Self {
        Self {
            api: true,
            worker: true,
        }
    }
}

/// The HTTP face of the composed app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppHttpConfig {
    /// The `IP:PORT` the composed router binds when `roles.api` is enabled.
    pub bind: String,
}

impl Default for AppHttpConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_string(),
        }
    }
}

/// The app's own DBOS application identity (`LaunchDefinedAgent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineSection {
    /// The DBOS application name (distinct from `aioverload-workflows`).
    pub app_name: String,
    /// The DBOS application version.
    pub app_version: String,
}

impl Default for EngineSection {
    fn default() -> Self {
        Self {
            app_name: DEFAULT_APP_NAME.to_string(),
            app_version: DEFAULT_APP_VERSION.to_string(),
        }
    }
}

/// The whole control-plane configuration: app-level settings plus each
/// hosted module's own configuration struct (unchanged from the daemons).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    /// The composed HTTP face.
    pub http: AppHttpConfig,
    /// The enabled roles (both enabled locally).
    pub roles: RolesConfig,
    /// The per-module `passive`/`active` switches (default `passive`).
    pub modules: ModulesConfig,
    /// The app's typed DBOS process identity.
    pub engine: EngineSection,
    /// This process's stable replica identity and lease/heartbeat
    /// intervals (ADR-0039 §4): fills `launcher.replica` and
    /// `workflows.replica` when those are left at their defaults.
    #[serde(default)]
    pub replica: aioverload_shared::replica::ReplicaConfig,
    /// How long a split `app-api` awaits a worker command reply, in ms.
    #[serde(default = "default_command_timeout_ms")]
    pub command_timeout_ms: u64,
    /// Bind address of the private `app-worker` HTTP face when the process
    /// runs `worker` without `api` (default `127.0.0.1:8961`). Serves only
    /// the guarded sandbox HTTP exceptions, never Portal or public routes.
    #[serde(default)]
    pub worker_bind: Option<String>,
    /// IAM configuration (`IAM_` env prefix or `[iam]`).
    pub iam: IamConfig,
    /// Launcher configuration (`LAUNCHER_` env prefix or `[launcher]`).
    pub launcher: LauncherConfig,
    /// Workflows configuration (`WORKFLOWS_` env prefix or `[workflows]`).
    pub workflows: WorkflowsConfig,
    /// Workitems configuration (`WORKITEMS_` env prefix or `[workitems]`).
    pub workitems: WorkitemsConfig,
    /// Sandbox configuration (`SANDBOX_` env prefix or `[sandbox]`).
    pub sandbox: SandboxConfig,
    /// GitHub connector configuration (`GITHUB_CONNECTOR_` env prefix or
    /// `[github]`).
    pub github: GithubConnectorConfig,
}

/// The default command timeout.
fn default_command_timeout_ms() -> u64 {
    DEFAULT_COMMAND_TIMEOUT_MS
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            http: AppHttpConfig::default(),
            roles: RolesConfig::default(),
            modules: ModulesConfig::default(),
            engine: EngineSection::default(),
            replica: aioverload_shared::replica::ReplicaConfig::default(),
            command_timeout_ms: DEFAULT_COMMAND_TIMEOUT_MS,
            worker_bind: None,
            iam: IamConfig::default(),
            launcher: LauncherConfig::default(),
            workflows: WorkflowsConfig::default(),
            workitems: WorkitemsConfig::default(),
            sandbox: SandboxConfig::default(),
            github: GithubConnectorConfig::default(),
        }
    }
}

impl AppConfig {
    /// Loads the layered configuration: defaults <- file <- environment <-
    /// `--set` overrides. App keys use the `APP_` prefix; the daemons'
    /// existing env prefixes (`IAM_`, `LAUNCHER_`, `WORKFLOWS_`,
    /// `WORKITEMS_`, `SANDBOX_`, `GITHUB_CONNECTOR_`) also map onto their
    /// sections so existing operator environments keep working.
    ///
    /// # Errors
    ///
    /// Returns an error when the file or an override is malformed.
    pub fn load(file: Option<&Path>, overrides: &[(String, String)]) -> SharedResult<Self> {
        Self::load_with_env(
            file,
            overrides,
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
        )
    }

    /// [`AppConfig::load`] with an explicit environment iterator (tests).
    ///
    /// # Errors
    ///
    /// Returns an error when the file or an override is malformed.
    pub fn load_with_env<I, K, V>(
        file: Option<&Path>,
        overrides: &[(String, String)],
        env: I,
    ) -> SharedResult<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mapped = env.into_iter().map(|(key, value)| {
            let raw = key.as_ref().trim();
            for (prefix, section) in DOMAIN_ENV_SECTIONS {
                if raw.len() > prefix.len() && raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
                    return (
                        format!("APP_{section}__{}", &raw[prefix.len()..]),
                        value.as_ref().to_string(),
                    );
                }
            }
            (raw.to_string(), value.as_ref().to_string())
        });
        let mut config: Self = load_with_env(
            ConfigRequest {
                file,
                env_prefix: "APP_",
                overrides,
            },
            mapped,
        )?;
        config.normalize();
        Ok(config)
    }

    /// Fills unset co-located URLs and the committed harness catalog path
    /// so a single-process local run boots from any working directory.
    pub fn normalize(&mut self) {
        if self.launcher.replica == aioverload_shared::replica::ReplicaConfig::default() {
            self.launcher.replica = self.replica.clone();
        }
        if self.workflows.replica == aioverload_shared::replica::ReplicaConfig::default() {
            self.workflows.replica = self.replica.clone();
        }
        if self.launcher.catalog.file.is_none() {
            let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../aioverload-launcher/catalog/harnesses.toml");
            if Path::new("catalog/harnesses.toml").exists() {
                self.launcher.catalog.file = Some(PathBuf::from("catalog/harnesses.toml"));
            } else if candidate.exists() {
                self.launcher.catalog.file = Some(candidate);
            }
        }

        let self_base = self.loopback_base_url();
        if self.roles.api {
            fill_default(
                &mut self.launcher.iam.url,
                "http://127.0.0.1:8080",
                &self_base,
            );
            fill_default(
                &mut self.launcher.sandbox.url,
                "http://127.0.0.1:8900",
                &self_base,
            );
            fill_default(
                &mut self.workflows.guard.iam_url,
                "http://127.0.0.1:8080",
                &self_base,
            );
            fill_default(
                &mut self.workflows.launcher.url,
                "http://127.0.0.1:8950",
                &self_base,
            );
            fill_default(
                &mut self.workitems.guard.iam_url,
                "http://127.0.0.1:8080",
                &self_base,
            );
            fill_default(
                &mut self.workitems.workflows.url,
                "http://127.0.0.1:8903",
                &self_base,
            );
            fill_default(
                &mut self.sandbox.guard.iam_url,
                "http://127.0.0.1:8080",
                &self_base,
            );
            fill_default(
                &mut self.github.guard.iam_url,
                "http://127.0.0.1:8080",
                &self_base,
            );
        }
        if self.workflows.iam.service_token.is_none() {
            self.workflows.iam.service_token = self.launcher.sandbox.service_token.clone();
        }
        if self.workitems.iam.service_token.is_none() {
            self.workitems.iam.service_token = self.launcher.sandbox.service_token.clone();
        }
        if self.github.iam.service_token.is_none() {
            self.github.iam.service_token = self
                .launcher
                .sandbox
                .service_token
                .clone()
                .map(aioverload_connectors::config::Secret::new);
        }
    }

    /// Validates the app-level settings before any module boots.
    ///
    /// # Errors
    ///
    /// Returns an error when no role is enabled or the bind address is invalid.
    pub fn validate(&self) -> SharedResult<()> {
        if !self.roles.api && !self.roles.worker {
            return Err("at least one of roles.api or roles.worker must be enabled".into());
        }
        if self.roles.api {
            self.http.bind.parse::<SocketAddr>().map_err(|e| {
                format!(
                    "http.bind `{}` is not a socket address: {e}",
                    self.http.bind
                )
            })?;
        }
        if self.engine.app_name.trim().len() < 3 || self.engine.app_version.trim().is_empty() {
            return Err("engine.app_name (>=3 chars) and engine.app_version are required".into());
        }
        if self.command_timeout_ms == 0 {
            return Err("command_timeout_ms must be greater than zero".into());
        }
        self.replica.validate()?;
        if let Some(bind) = &self.worker_bind {
            bind.parse::<SocketAddr>()
                .map_err(|e| format!("worker_bind `{bind}` is not a socket address: {e}"))?;
        }
        Ok(())
    }

    /// The bind address of the private worker HTTP face.
    #[must_use]
    pub fn worker_bind_addr(&self) -> &str {
        self.worker_bind.as_deref().unwrap_or("127.0.0.1:8961")
    }

    /// The loopback URL of the private worker HTTP face.
    #[must_use]
    pub fn worker_loopback_base_url(&self) -> String {
        match self.worker_bind_addr().parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_unspecified() => {
                format!("http://127.0.0.1:{}", addr.port())
            }
            Ok(addr) => format!("http://{addr}"),
            Err(_) => format!("http://{}", self.worker_bind_addr()),
        }
    }

    /// The loopback URL of the composed HTTP face (`0.0.0.0` maps to
    /// `127.0.0.1` for in-host self-reads).
    #[must_use]
    pub fn loopback_base_url(&self) -> String {
        match self.http.bind.parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_unspecified() => {
                format!("http://127.0.0.1:{}", addr.port())
            }
            Ok(addr) => format!("http://{addr}"),
            Err(_) => format!("http://{}", self.http.bind),
        }
    }
}

const DOMAIN_ENV_SECTIONS: [(&str, &str); 6] = [
    ("IAM_", "IAM"),
    ("LAUNCHER_", "LAUNCHER"),
    ("WORKFLOWS_", "WORKFLOWS"),
    ("WORKITEMS_", "WORKITEMS"),
    ("SANDBOX_", "SANDBOX"),
    ("GITHUB_CONNECTOR_", "GITHUB"),
];

fn fill_default(current: &mut String, default: &str, value: &str) {
    if current.trim().is_empty() || current == default {
        *current = value.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_is_the_default_for_every_module() {
        let config = AppConfig::load_with_env(None, &[], std::iter::empty::<(&str, &str)>())
            .expect("defaults parse");
        for (name, mode) in config.modules.entries() {
            assert_eq!(mode, ModuleMode::Passive, "{name} defaults to passive");
        }
        assert!(config.roles.api && config.roles.worker);
        assert_eq!(config.command_timeout_ms, DEFAULT_COMMAND_TIMEOUT_MS);
        assert_eq!(
            AppConfig::default().command_timeout_ms,
            DEFAULT_COMMAND_TIMEOUT_MS
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn daemon_env_prefixes_map_onto_their_sections() {
        let config = AppConfig::load_with_env(
            None,
            &[
                ("modules.launcher.mode".into(), "active".into()),
                ("roles.worker".into(), "false".into()),
            ],
            [
                ("LAUNCHER_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("WORKFLOWS_DB__URL", "postgres://127.0.0.1/wf"),
                ("APP_COMMAND_TIMEOUT_MS", "15000"),
            ],
        )
        .expect("env maps");
        assert_eq!(config.modules.launcher.mode, ModuleMode::Active);
        assert_eq!(config.modules.workflows.mode, ModuleMode::Passive);
        assert!(!config.roles.worker);
        assert_eq!(config.workflows.db.url, "postgres://127.0.0.1/wf");
        assert_eq!(
            config.launcher.events.nats_url.as_deref(),
            Some("nats://127.0.0.1:4222")
        );
        assert_eq!(config.command_timeout_ms, 15_000);
    }

    #[test]
    fn at_least_one_role_is_required() {
        let mut config = AppConfig::default();
        config.roles.api = false;
        config.roles.worker = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn the_example_config_parses() {
        let config = AppConfig::load_with_env(
            Some(Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/config.example.toml"
            ))),
            &[],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("config.example.toml parses");
        assert_eq!(config.command_timeout_ms, 30_000);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn the_compose_stack_config_drives_both_split_roles() {
        let file = Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../stack/config/app.toml"
        ));
        let worker = AppConfig::load_with_env(
            Some(file),
            &[],
            [
                ("APP_ROLES__API", "false"),
                ("APP_ROLES__WORKER", "true"),
                ("APP_WORKER_BIND", "0.0.0.0:8961"),
                ("APP_REPLICA__ID", "worker-1"),
                ("APP_SANDBOX__WORKER_URL", "http://app-worker:8961"),
            ],
        )
        .expect("stack/config/app.toml parses for a worker");
        assert!(!worker.roles.api && worker.roles.worker);
        assert_eq!(worker.worker_bind_addr(), "0.0.0.0:8961");
        assert_eq!(worker.launcher.replica.id, "worker-1");
        assert_eq!(worker.workflows.replica.id, "worker-1");
        assert_eq!(
            worker.launcher.sandbox.transport,
            aioverload_launcher::config::SandboxTransport::Nats
        );
        assert_eq!(worker.launcher.sandbox.url, "http://app-worker:8961");
        assert!(worker.validate().is_ok());

        let api = AppConfig::load_with_env(
            Some(file),
            &[],
            [
                ("APP_ROLES__API", "true"),
                ("APP_ROLES__WORKER", "false"),
                ("APP_REPLICA__ID", "api-1"),
                ("APP_SANDBOX__WORKER_URL", "http://app-worker:8961"),
            ],
        )
        .expect("stack/config/app.toml parses for an api");
        assert!(api.roles.api && !api.roles.worker);
        assert_eq!(api.replica.id, "api-1");
        assert_eq!(
            api.sandbox.worker_url.as_deref(),
            Some("http://app-worker:8961")
        );
        for (name, mode) in api.modules.entries() {
            assert_eq!(mode, ModuleMode::Active, "{name} is active in the stack");
        }
        assert_eq!(api.launcher.harness_api.url, "http://harness:8910");
        assert_eq!(api.workflows.guard.iam_url, "http://app-api:8960");
        assert_eq!(api.command_timeout_ms, 60_000);
        assert!(api.launcher.profiles.contains_key("ha-drill"));
        assert_eq!(
            api.github.github.repositories["smoke"].owner_repo,
            "AIOverload-io/factory-smoke"
        );
        assert!(api.validate().is_ok());
    }
}
