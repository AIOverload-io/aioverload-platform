//! The github connector's layered configuration: defaults <- file <- env
//! (`GITHUB_CONNECTOR_`) <- `--set`, assembled by
//! [`aioverload_shared::config`]. The prefix is `GITHUB_CONNECTOR_`, never
//! `GITHUB_` — the latter collides with GitHub Actions' own variables under
//! `deny_unknown_fields`. Secrets (the App private key, the webhook secret,
//! the iam service token) arrive only through this configuration, wrapped in
//! [`Secret`] (redacted `Debug`), and are validated at boot (ADR-0022 §9).

use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};

use crate::config::Secret;

/// Default bind address of the connector.
pub const DEFAULT_BIND: &str = "127.0.0.1:8904";
/// The default GitHub API base.
pub const DEFAULT_API_BASE: &str = "https://api.github.com";

/// The connector's full configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GithubConnectorConfig {
    /// Where the connector serves the webhook ingress.
    #[serde(default)]
    pub http: HttpConfig,
    /// The event backbone: the start commands, the action consumer, the
    /// guard's audit trail.
    #[serde(default)]
    pub events: EventsConfig,
    /// The own-state store (the delivery ledger and the command journal).
    #[serde(default)]
    pub db: DbConfig,
    /// The guard settings: the iam API and the token public key.
    #[serde(default)]
    pub guard: GuardConfig,
    /// The connector's own iam credential (outbound proofs).
    #[serde(default)]
    pub iam: IamConfig,
    /// The GitHub App settings.
    #[serde(default)]
    pub github: GithubConfig,
    /// The workflow the trigger starts.
    #[serde(default)]
    pub workflow: WorkflowConfig,
    /// The connector command journal.
    #[serde(default)]
    pub journal: JournalConfig,
}

/// The HTTP face: the public webhook ingress.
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

/// The event backbone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EventsConfig {
    /// The NATS URL; required — the audit trail is not optional.
    #[serde(default)]
    pub nats_url: Option<String>,
}

/// The Postgres database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// The database URL (the delivery ledger and the command journal).
    #[serde(default)]
    pub url: String,
}

/// The guard settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// The iam API base URL.
    #[serde(default)]
    pub iam_url: String,
    /// The platform token public key (base64), for proof verification.
    #[serde(default)]
    pub token_public_key: String,
    /// The iam read connect timeout, in milliseconds.
    #[serde(default = "default_iam_connect_timeout")]
    pub iam_connect_timeout_ms: u64,
    /// The iam read timeout, in milliseconds.
    #[serde(default = "default_iam_timeout")]
    pub iam_timeout_ms: u64,
}

fn default_iam_connect_timeout() -> u64 {
    2_000
}

fn default_iam_timeout() -> u64 {
    5_000
}

/// The connector's own iam credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IamConfig {
    /// The service token: the trigger's start commands and the action
    /// consumer's delegation reads mint/present with it. A secret.
    #[serde(default)]
    pub service_token: Option<Secret>,
}

/// The GitHub App settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubConfig {
    /// The App's client id — the `iss` of the App JWT.
    #[serde(default)]
    pub app_id: String,
    /// The configured installation ids, comma-separated (the code is
    /// installation-keyed; a richer multi-installation surface is a later
    /// manifest value). The env layer parses a bare number as an integer,
    /// so this accepts a string or a number and stringifies.
    #[serde(default, deserialize_with = "string_or_number")]
    pub installations: String,
    /// The label name that arms the one trigger (`issues.labeled`).
    #[serde(default)]
    pub triage_label: String,
    /// The API base, e.g. `https://api.github.com` — or the simulated
    /// GitHub of the acceptance suite. A non-HTTPS, non-loopback base logs
    /// a boot warning.
    #[serde(default = "default_api_base")]
    pub api_base: String,
    /// The App's RS256 private key (PEM). A secret.
    #[serde(default)]
    pub private_key: Option<Secret>,
    /// The webhook secret the ingress verifies HMAC against. A secret.
    #[serde(default)]
    pub webhook_secret: Option<Secret>,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}

impl Default for GithubConfig {
    fn default() -> Self {
        GithubConfig {
            app_id: String::new(),
            installations: String::new(),
            triage_label: String::new(),
            api_base: default_api_base(),
            private_key: None,
            webhook_secret: None,
        }
    }
}

impl std::fmt::Debug for GithubConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the secrets never print (Secret's Debug is redacted); the rest is
        // ordinary configuration
        f.debug_struct("GithubConfig")
            .field("app_id", &self.app_id)
            .field("installations", &self.installations)
            .field("triage_label", &self.triage_label)
            .field("api_base", &self.api_base)
            .field("private_key", &self.private_key)
            .field("webhook_secret", &self.webhook_secret)
            .finish()
    }
}

impl GithubConfig {
    /// The configured installation ids, parsed.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first malformed id.
    pub fn installation_ids(&self) -> SharedResult<Vec<u64>> {
        let mut ids = Vec::new();
        for raw in self.installations.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            ids.push(
                raw.parse::<u64>()
                    .map_err(|_| format!("the installation id `{raw}` is not a number"))?,
            );
        }
        Ok(ids)
    }
}

/// Deserializes a string-or-number config value as a string: the env layer
/// infers types, so a bare `42` arrives as an integer — stringify it.
fn string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::String(text) => Ok(text),
        serde_json::Value::Number(number) => Ok(number.to_string()),
        other => Err(serde::de::Error::custom(format!(
            "expected a string or a number, found {other}"
        ))),
    }
}

/// The workflow the trigger starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowConfig {
    /// The definition name.
    #[serde(default = "default_workflow_name")]
    pub name: String,
    /// The definition version to pin.
    #[serde(default = "default_workflow_version")]
    pub version: u32,
}

fn default_workflow_name() -> String {
    "github-issue-triage".to_string()
}

fn default_workflow_version() -> u32 {
    1
}

impl Default for WorkflowConfig {
    fn default() -> Self {
        WorkflowConfig {
            name: default_workflow_name(),
            version: default_workflow_version(),
        }
    }
}

/// The connector command journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalConfig {
    /// The reservation lease in milliseconds (ADR-0022 §7: 45 s — over the
    /// 30 s hold plus margin).
    #[serde(default = "default_journal_lease_ms")]
    pub lease_ms: u64,
}

fn default_journal_lease_ms() -> u64 {
    45_000
}

impl Default for JournalConfig {
    fn default() -> Self {
        JournalConfig {
            lease_ms: default_journal_lease_ms(),
        }
    }
}

impl GithubConnectorConfig {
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
            env_prefix: "GITHUB_CONNECTOR_",
            overrides,
        })
    }

    /// Validates the assembled configuration: the guard, the store, the App
    /// credentials and the trigger label are not optional.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate(&self) -> SharedResult<()> {
        if self.events.nats_url.is_none() {
            return Err(
                "events.nats_url is required: the guard's audit trail travels on the event bus"
                    .into(),
            );
        }
        if self.db.url.trim().is_empty() {
            return Err(
                "db.url is required: the delivery ledger and the command journal live in Postgres"
                    .into(),
            );
        }
        if self.guard.iam_url.trim().is_empty() {
            return Err("guard.iam_url is required: proofs mint against iam".into());
        }
        if self.guard.token_public_key.trim().is_empty() {
            return Err(
                "guard.token_public_key is required: proofs verify against iam's public key".into(),
            );
        }
        if self.iam.service_token.is_none() {
            return Err("iam.service_token is required: the start commands mint proofs with the connector's own credential".into());
        }
        if self.github.app_id.trim().is_empty() {
            return Err("github.app_id is required: it is the `iss` of the App JWT".into());
        }
        if self.github.installation_ids()?.is_empty() {
            return Err("github.installations is required: at least one installation id".into());
        }
        if self.github.triage_label.trim().is_empty() {
            return Err("github.triage_label is required: it arms the one trigger".into());
        }
        if self.github.private_key.is_none() {
            return Err("github.private_key is required: the App JWT signs with it".into());
        }
        if self.github.webhook_secret.is_none() {
            return Err(
                "github.webhook_secret is required: the ingress verifies HMAC against it".into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debug_redacts_every_secret() {
        let config = GithubConnectorConfig {
            iam: IamConfig {
                service_token: Some(Secret::new("service-token-value")),
            },
            github: GithubConfig {
                private_key: Some(Secret::new("pem-value")),
                webhook_secret: Some(Secret::new("webhook-secret-value")),
                ..GithubConfig::default()
            },
            ..GithubConnectorConfig::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("service-token-value"), "{debug}");
        assert!(!debug.contains("pem-value"), "{debug}");
        assert!(!debug.contains("webhook-secret-value"), "{debug}");
        assert!(debug.contains("(redacted)"), "{debug}");
    }

    #[test]
    fn installation_ids_parse_comma_separated() -> SharedResult<()> {
        let config = GithubConfig {
            installations: " 123, 456 ,".to_string(),
            ..GithubConfig::default()
        };
        assert_eq!(config.installation_ids()?, vec![123, 456]);
        let bad = GithubConfig {
            installations: "abc".to_string(),
            ..GithubConfig::default()
        };
        assert!(bad.installation_ids().is_err());
        Ok(())
    }

    #[test]
    fn validation_names_the_missing_piece() {
        let config = GithubConnectorConfig::default();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("events.nats_url"), "{error}");
    }
}
