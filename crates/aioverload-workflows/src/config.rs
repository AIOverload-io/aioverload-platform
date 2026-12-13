//! The daemon's layered configuration: defaults <- file <- env (`WORKFLOWS_`)
//! <- `--set`, assembled by [`aioverload_shared::config`]. Secrets (the
//! service credential) come from the environment, never from committed
//! files.

use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};

/// Default bind address of the daemon.
pub const DEFAULT_BIND: &str = "127.0.0.1:8903";
/// Default iam read connect timeout, in milliseconds.
pub const DEFAULT_IAM_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// Default iam read timeout, in milliseconds.
pub const DEFAULT_IAM_TIMEOUT_MS: u64 = 5_000;
/// The default DBOS application name.
pub const DEFAULT_APP_NAME: &str = "aioverload-workflows";
/// The default DBOS application version.
pub const DEFAULT_APP_VERSION: &str = "0.1.0";

/// The daemon's full configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WorkflowsConfig {
    /// Where the daemon serves the HTTP API.
    #[serde(default)]
    pub http: HttpConfig,
    /// The event backbone: lifecycle events, the guard's audit trail, the
    /// command face and the effect commands.
    #[serde(default)]
    pub events: EventsConfig,
    /// The own-state store and the engine's system database (one Postgres).
    #[serde(default)]
    pub db: DbConfig,
    /// The guard settings: the iam API and the token public key.
    #[serde(default)]
    pub guard: GuardConfig,
    /// The service's own iam credential (outbound proofs, delegation reads).
    #[serde(default)]
    pub iam: IamConfig,
    /// The launcher service: the agent step reconciles a run's terminal state
    /// against the launcher's authoritative run record.
    #[serde(default)]
    pub launcher: LauncherConfig,
    /// The engine settings.
    #[serde(default)]
    pub engine: EngineSection,
    /// The NATS command face.
    #[serde(default)]
    pub commands: CommandsConfig,
    /// This worker's stable replica/DBOS executor identity and lease
    /// intervals (ADR-0039 §4).
    #[serde(default)]
    pub replica: aioverload_shared::replica::ReplicaConfig,
}

/// The launcher service the agent step drives and reconciles against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LauncherConfig {
    /// The launcher HTTP base URL, e.g. `http://127.0.0.1:8901`. The agent
    /// step reads the authoritative run record here (`GET /v0/agents/{id}`)
    /// with the service token, reconciling a completion the live core NATS
    /// subscription may have missed while disconnected. Required when agent
    /// steps run.
    #[serde(default)]
    pub url: String,
}

/// The HTTP face.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// The bind address.
    #[serde(default = "default_bind")]
    pub bind: String,
}

fn default_bind() -> String {
    DEFAULT_BIND.to_string()
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            bind: default_bind(),
        }
    }
}

/// The event backbone: the bus URL plus the optional static authentication
/// of the service's bus identity (`nats_user`/`nats_password`, or
/// `nats_credentials_file` — never both). The one shared type in
/// `aioverload-events` carries the credential validation and the secret
/// redaction; the URL stays required — the audit trail is not optional.
pub use aioverload_events::bus::BusConfig as EventsConfig;

/// The Postgres database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// The database URL (the service's tables and the engine's `dbos`
    /// schema share it).
    #[serde(default)]
    pub url: String,
}

/// The guard settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// The iam API base URL.
    #[serde(default)]
    pub iam_url: String,
    /// The platform token public key (base64), for proof and token
    /// verification.
    #[serde(default)]
    pub token_public_key: String,
    /// The iam read connect timeout, in milliseconds.
    #[serde(default = "default_iam_connect_timeout")]
    pub iam_connect_timeout_ms: u64,
    /// The iam read timeout, in milliseconds.
    #[serde(default = "default_iam_timeout")]
    pub iam_timeout_ms: u64,
}

// A manual Default, not derived: an entirely absent `[guard]` section
// deserializes through `Default`, so it must match the serde field defaults
// above — a derived Default would zero the timeouts.
impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            iam_url: String::new(),
            token_public_key: String::new(),
            iam_connect_timeout_ms: DEFAULT_IAM_CONNECT_TIMEOUT_MS,
            iam_timeout_ms: DEFAULT_IAM_TIMEOUT_MS,
        }
    }
}

fn default_iam_connect_timeout() -> u64 {
    DEFAULT_IAM_CONNECT_TIMEOUT_MS
}

fn default_iam_timeout() -> u64 {
    DEFAULT_IAM_TIMEOUT_MS
}

/// The service's own iam credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IamConfig {
    /// The service token: the interpreter's effect commands mint proofs
    /// with it, and the command face's delegation reads present it. A
    /// secret — never committed, never logged.
    #[serde(default)]
    pub service_token: Option<String>,
}

impl std::fmt::Debug for IamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IamConfig")
            .field(
                "service_token",
                &self.service_token.as_ref().map(|_| "(redacted)"),
            )
            .finish()
    }
}

/// The engine settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineSection {
    /// The DBOS application name.
    #[serde(default = "default_app_name")]
    pub app_name: String,
    /// The DBOS application version — mandatory, recovery is version-scoped.
    #[serde(default = "default_app_version")]
    pub app_version: String,
}

fn default_app_name() -> String {
    DEFAULT_APP_NAME.to_string()
}

fn default_app_version() -> String {
    DEFAULT_APP_VERSION.to_string()
}

impl Default for EngineSection {
    fn default() -> Self {
        EngineSection {
            app_name: default_app_name(),
            app_version: default_app_version(),
        }
    }
}

/// The NATS command face.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandsConfig {
    /// Whether the daemon serves the command face.
    #[serde(default = "default_commands_enabled")]
    pub enabled: bool,
    /// The JetStream stream carrying the durable commands (WorkQueue).
    #[serde(default = "default_commands_stream")]
    pub stream: String,
    /// The durable pull consumer name, shared by every instance.
    #[serde(default = "default_commands_durable")]
    pub durable: String,
}

fn default_commands_enabled() -> bool {
    true
}

fn default_commands_stream() -> String {
    crate::commands::DEFAULT_STREAM.to_string()
}

fn default_commands_durable() -> String {
    crate::commands::DEFAULT_DURABLE.to_string()
}

impl Default for CommandsConfig {
    fn default() -> Self {
        CommandsConfig {
            enabled: default_commands_enabled(),
            stream: default_commands_stream(),
            durable: default_commands_durable(),
        }
    }
}

impl WorkflowsConfig {
    /// Loads the layered configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when a layer is malformed.
    pub fn load(
        file: Option<&std::path::Path>,
        overrides: &[(String, String)],
    ) -> SharedResult<Self> {
        aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
            file,
            env_prefix: "WORKFLOWS_",
            overrides,
        })
    }

    /// Validates the active configuration: the guard, the engine and the
    /// service credential minting effect proofs are not optional.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate(&self) -> SharedResult<()> {
        self.validate_read_only()?;
        if self.iam.service_token.is_none() {
            return Err(
                "iam.service_token is required: the interpreter's effect commands mint proofs with the service's own credential"
                    .into(),
            );
        }
        Ok(())
    }

    /// Validates the read-only (passive) configuration: no write credential
    /// is required to serve guarded reads over a store owned elsewhere.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate_read_only(&self) -> SharedResult<()> {
        self.replica.validate()?;
        if self.events.nats_url.is_none() {
            return Err(
                "events.nats_url is required: the guard's audit trail travels on the event bus, and an allow that cannot be audited is withdrawn"
                    .into(),
            );
        }
        self.events.validate()?;
        if self.db.url.trim().is_empty() {
            return Err(
                "db.url is required: the own state and the engine's system database live in Postgres"
                    .into(),
            );
        }
        if self.guard.iam_url.trim().is_empty() {
            return Err("guard.iam_url is required: fresh principals are read from iam".into());
        }
        if self.guard.token_public_key.trim().is_empty() {
            return Err(
                "guard.token_public_key is required: tokens and proofs verify against iam's public key"
                    .into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(file: Option<&std::path::Path>) -> SharedResult<WorkflowsConfig> {
        aioverload_shared::config::load_with_env(
            aioverload_shared::config::ConfigRequest {
                file,
                env_prefix: "WORKFLOWS_",
                overrides: &[],
            },
            std::iter::empty::<(&str, &str)>(),
        )
    }

    /// A `[guard]` section the layers leave out — entirely or partially —
    /// keeps the documented iam timeouts: an absent section deserializes
    /// through the matching `Default`, a partial one through the serde field
    /// defaults.
    #[test]
    fn missing_sections_keep_their_documented_defaults() -> SharedResult<()> {
        let config = load(None)?;
        assert_eq!(
            config.guard.iam_connect_timeout_ms,
            DEFAULT_IAM_CONNECT_TIMEOUT_MS
        );
        assert_eq!(config.guard.iam_timeout_ms, DEFAULT_IAM_TIMEOUT_MS);
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(config.engine.app_name, DEFAULT_APP_NAME);
        assert_eq!(config.engine.app_version, DEFAULT_APP_VERSION);
        assert_eq!(config.commands.stream, crate::commands::DEFAULT_STREAM);

        let file =
            std::env::temp_dir().join(format!("workflows-config-{}.toml", std::process::id()));
        std::fs::write(&file, "[guard]\niam_url = \"http://127.0.0.1:8080\"\n")?;
        let config = load(Some(&file))?;
        assert_eq!(config.guard.iam_url, "http://127.0.0.1:8080");
        assert_eq!(
            config.guard.iam_connect_timeout_ms,
            DEFAULT_IAM_CONNECT_TIMEOUT_MS
        );
        assert_eq!(config.guard.iam_timeout_ms, DEFAULT_IAM_TIMEOUT_MS);
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair and never renders — the shared `BusConfig` path.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> SharedResult<()> {
        let config = aioverload_shared::config::load_with_env::<WorkflowsConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "WORKFLOWS_",
                overrides: &[],
            },
            [
                ("WORKFLOWS_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("WORKFLOWS_EVENTS__NATS_USER", "workflows"),
                ("WORKFLOWS_EVENTS__NATS_PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        let options = config.events.bus_options(crate::SERVICE)?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some(crate::SERVICE));
        assert_eq!(options.username.as_deref(), Some("workflows"));
        assert_eq!(options.password.as_deref(), Some("sentinel-nats-secret"));
        let debug = format!("{:?}", config.events);
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        // defaults unchanged: no authentication
        let config = load(None)?;
        assert_eq!(config.events.nats_user, None);
        assert_eq!(config.events.nats_password, None);
        assert_eq!(config.events.nats_credentials_file, None);

        // an incomplete pair is refused at config validation, before any
        // connection
        let config = aioverload_shared::config::load_with_env::<WorkflowsConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "WORKFLOWS_",
                overrides: &[],
            },
            [("WORKFLOWS_EVENTS__NATS_USER", "workflows")],
        )?;
        let error = config.events.validate().unwrap_err().to_string();
        assert!(error.contains("without a password"), "{error}");
        Ok(())
    }
}
