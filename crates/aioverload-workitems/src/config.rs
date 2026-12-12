//! The daemon's layered configuration: defaults <- file <- env
//! (`WORKITEMS_`) <- `--set`, assembled by [`aioverload_shared::config`].
//! Secrets (the service credential) come from the environment, never from
//! committed files.

use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};

/// Default bind address of the daemon.
pub const DEFAULT_BIND: &str = "127.0.0.1:8905";
/// The default story-refinement workflow name.
pub const DEFAULT_STORY_WORKFLOW: &str = "story-refinement";
/// The default story-refinement workflow version.
pub const DEFAULT_STORY_WORKFLOW_VERSION: u32 = 1;
/// The default story-implementation workflow name.
pub const DEFAULT_IMPLEMENTATION_WORKFLOW: &str = "story-implementation";
/// The default story-implementation workflow version.
pub const DEFAULT_IMPLEMENTATION_WORKFLOW_VERSION: u32 = 1;
/// The default reconciler sweep interval, in seconds.
pub const DEFAULT_RECONCILE_INTERVAL_SECS: u64 = 15;

/// The daemon's full configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WorkitemsConfig {
    /// Where the daemon serves the HTTP API.
    #[serde(default)]
    pub http: HttpConfig,
    /// The event backbone.
    #[serde(default)]
    pub events: EventsConfig,
    /// The own-state store.
    #[serde(default)]
    pub db: DbConfig,
    /// The guard settings: the iam API and the token public key.
    #[serde(default)]
    pub guard: GuardConfig,
    /// The service's own iam credential.
    #[serde(default)]
    pub iam: IamConfig,
    /// The workflows service: the start client and the execution reader.
    #[serde(default)]
    pub workflows: WorkflowsConfig,
    /// The story-refinement workflow binding.
    #[serde(default)]
    pub story_workflow: StoryWorkflowConfig,
    /// The story-implementation workflow binding.
    #[serde(default)]
    pub implementation_workflow: ImplementationWorkflowConfig,
    /// The reconciler.
    #[serde(default)]
    pub reconcile: ReconcileConfig,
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
    /// The database URL.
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
    /// The platform token public key (base64).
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
            iam_connect_timeout_ms: default_iam_connect_timeout(),
            iam_timeout_ms: default_iam_timeout(),
        }
    }
}

fn default_iam_connect_timeout() -> u64 {
    2_000
}

fn default_iam_timeout() -> u64 {
    5_000
}

/// The service's own iam credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IamConfig {
    /// The service token: the start commands mint proofs with it, the
    /// delegation introspection and the execution reads present it. A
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

/// The workflows service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WorkflowsConfig {
    /// The workflows HTTP base URL (the authoritative execution read).
    #[serde(default)]
    pub url: String,
}

/// The story-refinement workflow binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoryWorkflowConfig {
    /// The definition name.
    #[serde(default = "default_story_workflow")]
    pub name: String,
    /// The definition version.
    #[serde(default = "default_story_workflow_version")]
    pub version: u32,
}

fn default_story_workflow() -> String {
    DEFAULT_STORY_WORKFLOW.to_string()
}

fn default_story_workflow_version() -> u32 {
    DEFAULT_STORY_WORKFLOW_VERSION
}

impl Default for StoryWorkflowConfig {
    fn default() -> Self {
        StoryWorkflowConfig {
            name: default_story_workflow(),
            version: default_story_workflow_version(),
        }
    }
}

/// The story-implementation workflow binding (ADR-0026 §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplementationWorkflowConfig {
    /// The definition name.
    #[serde(default = "default_implementation_workflow")]
    pub name: String,
    /// The definition version.
    #[serde(default = "default_implementation_workflow_version")]
    pub version: u32,
}

fn default_implementation_workflow() -> String {
    DEFAULT_IMPLEMENTATION_WORKFLOW.to_string()
}

fn default_implementation_workflow_version() -> u32 {
    DEFAULT_IMPLEMENTATION_WORKFLOW_VERSION
}

impl Default for ImplementationWorkflowConfig {
    fn default() -> Self {
        ImplementationWorkflowConfig {
            name: default_implementation_workflow(),
            version: default_implementation_workflow_version(),
        }
    }
}

/// The reconciler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileConfig {
    /// The sweep interval, in seconds.
    #[serde(default = "default_reconcile_interval")]
    pub interval_secs: u64,
}

fn default_reconcile_interval() -> u64 {
    DEFAULT_RECONCILE_INTERVAL_SECS
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        ReconcileConfig {
            interval_secs: default_reconcile_interval(),
        }
    }
}

impl WorkitemsConfig {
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
            env_prefix: "WORKITEMS_",
            overrides,
        })
    }

    /// Validates the assembled configuration.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate(&self) -> SharedResult<()> {
        self.validate_read_only()?;
        if self.iam.service_token.is_none() {
            return Err(
                "iam.service_token is required: the start commands mint proofs with the service's own credential"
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
        if self.events.nats_url.is_none() {
            return Err(
                "events.nats_url is required: the guard's audit trail travels on the event bus"
                    .into(),
            );
        }
        self.events.validate()?;
        if self.db.url.trim().is_empty() {
            return Err("db.url is required: the own state lives in Postgres".into());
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
        if self.workflows.url.trim().is_empty() {
            return Err(
                "workflows.url is required: the reconciler reads the authoritative execution state"
                    .into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(file: Option<&std::path::Path>) -> SharedResult<WorkitemsConfig> {
        aioverload_shared::config::load_with_env(
            aioverload_shared::config::ConfigRequest {
                file,
                env_prefix: "WORKITEMS_",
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
        assert_eq!(config.guard.iam_connect_timeout_ms, 2_000);
        assert_eq!(config.guard.iam_timeout_ms, 5_000);
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(config.story_workflow.name, DEFAULT_STORY_WORKFLOW);
        assert_eq!(
            config.story_workflow.version,
            DEFAULT_STORY_WORKFLOW_VERSION
        );
        assert_eq!(
            config.implementation_workflow.name,
            DEFAULT_IMPLEMENTATION_WORKFLOW
        );
        assert_eq!(
            config.implementation_workflow.version,
            DEFAULT_IMPLEMENTATION_WORKFLOW_VERSION
        );
        assert_eq!(
            config.reconcile.interval_secs,
            DEFAULT_RECONCILE_INTERVAL_SECS
        );

        let file =
            std::env::temp_dir().join(format!("workitems-config-{}.toml", std::process::id()));
        std::fs::write(&file, "[guard]\niam_url = \"http://127.0.0.1:8080\"\n")?;
        let config = load(Some(&file))?;
        assert_eq!(config.guard.iam_url, "http://127.0.0.1:8080");
        assert_eq!(config.guard.iam_connect_timeout_ms, 2_000);
        assert_eq!(config.guard.iam_timeout_ms, 5_000);
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair and never renders — the shared `BusConfig` path.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> SharedResult<()> {
        let config = aioverload_shared::config::load_with_env::<WorkitemsConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "WORKITEMS_",
                overrides: &[],
            },
            [
                ("WORKITEMS_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("WORKITEMS_EVENTS__NATS_USER", "workitems"),
                ("WORKITEMS_EVENTS__NATS_PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        let options = config.events.bus_options(crate::SERVICE)?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some(crate::SERVICE));
        assert_eq!(options.username.as_deref(), Some("workitems"));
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
        let config = aioverload_shared::config::load_with_env::<WorkitemsConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "WORKITEMS_",
                overrides: &[],
            },
            [("WORKITEMS_EVENTS__NATS_USER", "workitems")],
        )?;
        let error = config.events.validate().unwrap_err().to_string();
        assert!(error.contains("without a password"), "{error}");
        Ok(())
    }
}
