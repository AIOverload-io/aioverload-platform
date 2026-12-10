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
    /// The object store of the snapshot/publish hand-off (ADR-0026 §3).
    #[serde(default)]
    pub objects: ObjectsConfig,
    /// The snapshot retention (ADR-0027 §5): destructive, disabled by
    /// default.
    #[serde(default)]
    pub retention: RetentionConfig,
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

/// The event backbone: the bus URL plus the optional static authentication
/// of the connector's bus identity (`nats_user`/`nats_password`, or
/// `nats_credentials_file` — never both). The one shared type in
/// `aioverload-events` carries the credential validation and the secret
/// redaction; the URL stays required — the audit trail is not optional.
pub use aioverload_events::bus::BusConfig as EventsConfig;

/// The Postgres database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// The database URL (the delivery ledger and the command journal).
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
    /// The App's client id — the `iss` of the App JWT. The env layer parses
    /// a bare number as an integer, so this accepts a string or a number
    /// and stringifies.
    #[serde(default, deserialize_with = "string_or_number")]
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
    /// The allowlisted repository catalog of ADR-0026 §4: opaque keys
    /// (`platform`, `docs`, …) resolved to the repository coordinates the
    /// snapshot/publish actions use. A caller supplies the key, never a
    /// URL, an owner/repo string or credentials.
    #[serde(default)]
    pub repositories: std::collections::BTreeMap<String, RepositoryEntry>,
}

/// One allowlisted repository of the catalog (ADR-0026 §4): the opaque key
/// resolves to these coordinates — nothing about the target is
/// caller-supplied beyond the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryEntry {
    /// The `owner/repo` slug, e.g. `AIOverload-io/aioverload-platform`.
    #[serde(default)]
    pub owner_repo: String,
    /// The App installation covering the repository.
    #[serde(default)]
    pub installation: u64,
    /// The branch the snapshot pins and the pull request targets.
    #[serde(default)]
    pub base_branch: String,
    /// The external work-item import opt-in (ADR-0035 §6): only a repository
    /// with the flag enabled maps its `issues.opened` / `edited` / `closed`
    /// / `reopened` deliveries to the guarded import command. Default
    /// false — adding a repository to the catalog never imports it.
    #[serde(default)]
    pub import_issues: bool,
}

impl RepositoryEntry {
    /// Validates one catalog entry: the `owner/repo` shape, a positive
    /// installation and a non-empty base branch.
    ///
    /// # Errors
    ///
    /// Returns the rule the entry breaks.
    pub fn validate(&self) -> Result<(), String> {
        let mut parts = self.owner_repo.split('/');
        let owner = parts.next().unwrap_or_default();
        let repo = parts.next().unwrap_or_default();
        if owner.is_empty()
            || repo.is_empty()
            || parts.next().is_some()
            || self.owner_repo.chars().any(char::is_whitespace)
        {
            return Err(format!(
                "the repository entry `{}` is not an `owner/repo` slug",
                self.owner_repo
            ));
        }
        if self.installation == 0 {
            return Err(format!(
                "the repository `{}` carries no installation id",
                self.owner_repo
            ));
        }
        if self.base_branch.trim().is_empty() {
            return Err(format!(
                "the repository `{}` carries no base branch",
                self.owner_repo
            ));
        }
        Ok(())
    }

    /// The owner half of the `owner/repo` slug (the pull-request `head`
    /// qualifier).
    #[must_use]
    pub fn owner(&self) -> &str {
        self.owner_repo.split('/').next().unwrap_or_default()
    }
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
            repositories: std::collections::BTreeMap::new(),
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
            .field("repositories", &self.repositories)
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

    /// Resolves one webhook delivery's repository against the catalog
    /// (ADR-0035 §6): the entries whose `owner_repo` AND `installation`
    /// both match exactly. Among the exact matches the import-enabled
    /// entry wins — the boot validation refuses two enabled entries on
    /// the same coordinates, so at most one exists, and a non-importing
    /// alias must never shadow it (the import's `repository_key` is read
    /// from the resolved entry). Without an enabled match the first key
    /// in sorted order wins (the map is a `BTreeMap`) — the opted-out
    /// determination is then the same for every alias, so the fallback
    /// changes nothing but the key the ledger names.
    #[must_use]
    pub fn catalog_entry(
        &self,
        installation_id: u64,
        owner_repo: &str,
    ) -> Option<(&String, &RepositoryEntry)> {
        let mut first = None;
        for (key, entry) in &self.repositories {
            if entry.installation == installation_id && entry.owner_repo == owner_repo {
                if entry.import_issues {
                    return Some((key, entry));
                }
                if first.is_none() {
                    first = Some((key, entry));
                }
            }
        }
        first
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

/// The object store of the snapshot/publish hand-off (ADR-0026 §3): the
/// same bucket the launcher writes artifacts to — a deployment concern. The
/// connector writes snapshots only under its own
/// `connectors/github/snapshots/` prefix and reads change-set keys only
/// under the launcher's configured artifacts prefix. Platform
/// configuration, redacted like every secret; absent, the snapshot/publish
/// actions fail deterministically (a boot warning says so).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectsConfig {
    /// The S3-compatible storage; unset means no snapshot/publish hand-off.
    #[serde(default)]
    pub s3: Option<aioverload_shared::objects::ObjectStorageConfig>,
    /// The launcher's artifacts key prefix: change-set keys are read only
    /// under `<prefix>/runs/` — the connector's defense-in-depth mirror of
    /// the launcher's seed-prefix rule, enforced before any object-store
    /// call.
    #[serde(default = "default_change_set_prefix")]
    pub change_set_prefix: String,
}

/// Default snapshot retention sweep interval, in seconds (one hour,
/// ADR-0027 §4).
pub const DEFAULT_RETENTION_INTERVAL_SECS: u64 = 3_600;
/// Default retention batch size: rows/objects per pass (ADR-0027 §4).
pub const DEFAULT_RETENTION_BATCH_SIZE: i64 = 500;
/// Default tombstone grace, in days: the window before a tombstone row is
/// hard-deleted (ADR-0027 §4).
pub const DEFAULT_TOMBSTONE_GRACE_DAYS: u32 = 7;
/// Default orphan grace, in hours: never touch objects younger than this
/// (ADR-0027 §4).
pub const DEFAULT_ORPHAN_GRACE_HOURS: u64 = 24;
/// Default snapshot class duration, in days (ADR-0027 §5): far over the
/// consuming workflow's deadline (the longest committed definition,
/// `story-implementation`, has `deadline_secs = 5400`) — the documented
/// margin is what makes age-based expiry safe without a cross-service
/// `last_used` read.
pub const DEFAULT_SNAPSHOT_DAYS: u32 = 30;

/// The snapshot retention of ADR-0027 §5 (the §4 shape): destructive,
/// disabled by default. With the default config no row and no object is
/// ever deleted — the master switch defaults to off, and the sweep's first
/// pass runs only after one full interval, so a boot never destroys data.
///
/// The active-work protection is the ADR's deadline-margin invariant: a
/// snapshot is consumed by the launcher's seed within one execution of its
/// creation, so a class duration exceeding the longest consumer workflow's
/// deadline by the documented margin never reaps a snapshot an active
/// execution still needs. **The invariant an operator must keep: the
/// snapshot duration must exceed the longest consumer workflow's
/// deadline.** A duration of `0` keeps snapshots forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// The master switch — default keep-forever. Only consulted for new
    /// snapshots' `expires_at` and for the sweep loop; nothing destructive
    /// runs while it is off.
    #[serde(default)]
    pub enabled: bool,
    /// How often the sweep runs, in seconds; `0` disables the loop
    /// entirely (the first pass included).
    #[serde(default = "default_retention_interval_secs")]
    pub interval_secs: u64,
    /// Rows/objects per pass.
    #[serde(default = "default_retention_batch_size")]
    pub batch_size: i64,
    /// The window before a tombstone row is hard-deleted, in days.
    #[serde(default = "default_tombstone_grace_days")]
    pub tombstone_grace_days: u32,
    /// Never touch objects younger than this, in hours — an in-flight
    /// upload (object put, row pending) is always younger than the grace.
    /// Must be positive: a zero grace could delete an upload in flight,
    /// so the boot validation refuses it.
    #[serde(default = "default_orphan_grace_hours")]
    pub orphan_grace_hours: u64,
    /// The snapshot class duration, in days; `0` keeps snapshots forever.
    /// Must exceed the longest consumer workflow's deadline.
    #[serde(default = "default_snapshot_days")]
    pub snapshot_days: u32,
}

/// Field default: [`DEFAULT_RETENTION_INTERVAL_SECS`].
fn default_retention_interval_secs() -> u64 {
    DEFAULT_RETENTION_INTERVAL_SECS
}

/// Field default: [`DEFAULT_RETENTION_BATCH_SIZE`].
fn default_retention_batch_size() -> i64 {
    DEFAULT_RETENTION_BATCH_SIZE
}

/// Field default: [`DEFAULT_TOMBSTONE_GRACE_DAYS`].
fn default_tombstone_grace_days() -> u32 {
    DEFAULT_TOMBSTONE_GRACE_DAYS
}

/// Field default: [`DEFAULT_ORPHAN_GRACE_HOURS`].
fn default_orphan_grace_hours() -> u64 {
    DEFAULT_ORPHAN_GRACE_HOURS
}

/// Field default: [`DEFAULT_SNAPSHOT_DAYS`].
fn default_snapshot_days() -> u32 {
    DEFAULT_SNAPSHOT_DAYS
}

// A manual Default, not derived: an entirely absent `[retention]` section
// deserializes through `Default`, so it must match the serde field defaults
// above — a derived Default would zero every duration and grace.
impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig {
            enabled: false,
            interval_secs: DEFAULT_RETENTION_INTERVAL_SECS,
            batch_size: DEFAULT_RETENTION_BATCH_SIZE,
            tombstone_grace_days: DEFAULT_TOMBSTONE_GRACE_DAYS,
            orphan_grace_hours: DEFAULT_ORPHAN_GRACE_HOURS,
            snapshot_days: DEFAULT_SNAPSHOT_DAYS,
        }
    }
}

impl RetentionConfig {
    /// The configured snapshot duration, consulted only when the master
    /// switch is on. `None` keeps snapshots forever — retention disabled or
    /// a duration of `0`.
    #[must_use]
    pub fn snapshot_duration(&self) -> Option<chrono::Duration> {
        if !self.enabled || self.snapshot_days == 0 {
            return None;
        }
        Some(chrono::Duration::days(i64::from(self.snapshot_days)))
    }
}

/// The launcher's default artifacts prefix (`artifacts.prefix`).
fn default_change_set_prefix() -> String {
    "launcher".to_string()
}

// A manual Default, not derived: an entirely absent `[objects]` section
// deserializes through `Default`, so it must match the serde field defaults
// above — a derived Default would blank the change-set prefix.
impl Default for ObjectsConfig {
    fn default() -> Self {
        ObjectsConfig {
            s3: None,
            change_set_prefix: default_change_set_prefix(),
        }
    }
}

impl ObjectsConfig {
    /// Validates the section: the prefix is a clean relative key prefix,
    /// and a configured store builds its client (fail at boot, not at the
    /// first call).
    ///
    /// # Errors
    ///
    /// Returns the rule the section breaks.
    pub fn validate(&self) -> SharedResult<()> {
        let prefix = self.change_set_prefix.trim();
        if prefix.is_empty()
            || prefix.starts_with('/')
            || prefix.ends_with('/')
            || prefix
                .split('/')
                .any(|segment| segment.is_empty() || segment == "..")
        {
            return Err(format!(
                "objects.change_set_prefix `{prefix}` must be a relative key prefix without empty or `..` segments"
            )
            .into());
        }
        if let Some(s3) = &self.s3 {
            s3.client()
                .map_err(|e| format!("objects.s3 does not build a client: {e}"))?;
        }
        Ok(())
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
        self.events.validate()?;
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
        for (key, entry) in &self.github.repositories {
            if key.trim().is_empty() || key.contains('/') || key.contains(char::is_whitespace) {
                return Err(format!(
                    "the repository catalog key `{key}` must be a non-empty slug without `/` or whitespace"
                )
                .into());
            }
            entry
                .validate()
                .map_err(|e| format!("github.repositories.{key}: {e}"))?;
        }
        // the import resolves its repository_key from the delivery's
        // owner_repo + installation (ADR-0035 §6): two import-enabled
        // entries on the same coordinates would make that resolution
        // ambiguous, so the boot refuses them — aliasing stays allowed for
        // entries that do not import (the actions resolve by key)
        let mut import_coordinates: std::collections::BTreeMap<(u64, &str), &String> =
            std::collections::BTreeMap::new();
        for (key, entry) in &self.github.repositories {
            if !entry.import_issues {
                continue;
            }
            let coordinates = (entry.installation, entry.owner_repo.as_str());
            if let Some(first) = import_coordinates.insert(coordinates, key) {
                return Err(format!(
                    "github.repositories.{first} and github.repositories.{key} both import issues from `{}` on installation {}: the import's repository_key resolution would be ambiguous",
                    entry.owner_repo, entry.installation
                )
                .into());
            }
        }
        self.objects.validate()?;
        if self.retention.batch_size <= 0 {
            return Err("retention.batch_size must be positive".into());
        }
        if self.retention.orphan_grace_hours == 0 {
            return Err(
                "retention.orphan_grace_hours must be positive: a zero grace could delete an object whose upload is still in flight"
                    .into(),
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

    /// A `[guard]` section the layers leave out — entirely or partially —
    /// keeps the documented iam timeouts: an absent section deserializes
    /// through the matching `Default`, a partial one through the serde field
    /// defaults.
    #[test]
    fn missing_sections_keep_their_documented_defaults() -> SharedResult<()> {
        let load = |file: Option<&std::path::Path>| {
            aioverload_shared::config::load_with_env::<GithubConnectorConfig, _, _, _>(
                aioverload_shared::config::ConfigRequest {
                    file,
                    env_prefix: "GITHUB_CONNECTOR_",
                    overrides: &[],
                },
                std::iter::empty::<(&str, &str)>(),
            )
        };

        let config = load(None)?;
        assert_eq!(config.guard.iam_connect_timeout_ms, 2_000);
        assert_eq!(config.guard.iam_timeout_ms, 5_000);
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(config.github.api_base, DEFAULT_API_BASE);
        assert_eq!(config.journal.lease_ms, 45_000);
        assert_eq!(config.workflow.name, "github-issue-triage");
        assert!(config.github.repositories.is_empty());
        assert!(config.objects.s3.is_none());
        assert_eq!(config.objects.change_set_prefix, "launcher");
        // the retention section: disabled by default, the documented
        // durations and graces intact
        assert!(!config.retention.enabled);
        assert_eq!(config.retention.interval_secs, 3_600);
        assert_eq!(config.retention.batch_size, 500);
        assert_eq!(config.retention.tombstone_grace_days, 7);
        assert_eq!(config.retention.orphan_grace_hours, 24);
        assert_eq!(config.retention.snapshot_days, 30);
        assert_eq!(config.retention.snapshot_duration(), None);

        let file = std::env::temp_dir().join(format!(
            "github-connector-config-{}.toml",
            std::process::id()
        ));
        std::fs::write(&file, "[guard]\niam_url = \"http://127.0.0.1:8080\"\n")?;
        let config = load(Some(&file))?;
        assert_eq!(config.guard.iam_url, "http://127.0.0.1:8080");
        assert_eq!(config.guard.iam_connect_timeout_ms, 2_000);
        assert_eq!(config.guard.iam_timeout_ms, 5_000);
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// The repository catalog and the object store load through the env
    /// layer exactly as the acceptance spawns them: the nested catalog keys
    /// lowercase into the map, the S3 section nests under `objects.s3`.
    #[test]
    fn the_catalog_and_objects_load_from_env() -> SharedResult<()> {
        let config = aioverload_shared::config::load_with_env::<GithubConnectorConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "GITHUB_CONNECTOR_",
                overrides: &[],
            },
            [
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__OWNER_REPO",
                    "octo/platform",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__INSTALLATION",
                    "42",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__BASE_BRANCH",
                    "main",
                ),
                (
                    "GITHUB_CONNECTOR_OBJECTS__S3__ENDPOINT",
                    "http://127.0.0.1:8333",
                ),
                ("GITHUB_CONNECTOR_OBJECTS__S3__BUCKET", "artifacts"),
                ("GITHUB_CONNECTOR_OBJECTS__S3__ACCESS_KEY_ID", "key-id"),
                (
                    "GITHUB_CONNECTOR_OBJECTS__S3__SECRET_ACCESS_KEY",
                    "s3-secret-value",
                ),
                ("GITHUB_CONNECTOR_OBJECTS__S3__ALLOW_HTTP", "true"),
            ],
        )?;
        let entry = config
            .github
            .repositories
            .get("platform")
            .expect("the catalog entry");
        assert_eq!(entry.owner_repo, "octo/platform");
        assert_eq!(entry.installation, 42);
        assert_eq!(entry.base_branch, "main");
        assert_eq!(entry.owner(), "octo");
        entry.validate().expect("a valid entry");
        let s3 = config.objects.s3.as_ref().expect("the s3 section");
        assert_eq!(s3.bucket, "artifacts");
        assert_eq!(config.objects.change_set_prefix, "launcher");
        // the S3 secret never renders
        let debug = format!("{config:?}");
        assert!(!debug.contains("s3-secret-value"), "{debug}");
        // a configured store builds its client at boot
        config.objects.validate()?;
        Ok(())
    }

    /// The App identity loads through the env layer exactly as a real
    /// deployment sets it: a bare numeric App id or installation id arrives
    /// as an integer (the env layer infers types) and must stringify — the
    /// first live smoke run failed on a numeric App id before
    /// `string_or_number` covered `app_id`.
    #[test]
    fn the_app_identity_loads_numeric_env_values() -> SharedResult<()> {
        let config = aioverload_shared::config::load_with_env::<GithubConnectorConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "GITHUB_CONNECTOR_",
                overrides: &[],
            },
            [
                ("GITHUB_CONNECTOR_GITHUB__APP_ID", "1234567"),
                ("GITHUB_CONNECTOR_GITHUB__INSTALLATIONS", "7654321"),
            ],
        )?;
        assert_eq!(config.github.app_id, "1234567");
        assert_eq!(config.github.installations, "7654321");
        Ok(())
    }

    /// The snapshot duration is consulted only when the master switch is
    /// on: disabled or a zeroed duration keeps every snapshot forever.
    #[test]
    fn the_snapshot_duration_follows_the_master_switch() {
        let disabled = RetentionConfig::default();
        assert_eq!(disabled.snapshot_duration(), None);
        let enabled = RetentionConfig {
            enabled: true,
            ..RetentionConfig::default()
        };
        assert_eq!(
            enabled.snapshot_duration(),
            Some(chrono::Duration::days(30)),
            "the enabled policy expires snapshots at now + 30 days"
        );
        let zeroed = RetentionConfig {
            snapshot_days: 0,
            ..enabled
        };
        assert_eq!(
            zeroed.snapshot_duration(),
            None,
            "a duration of 0 keeps snapshots forever"
        );
    }

    /// The retention validation bites: a non-positive batch or a zero
    /// orphan grace fails the boot.
    #[test]
    fn retention_validation_bites() {
        let valid = || {
            let mut config = GithubConnectorConfig::default();
            config.events.nats_url = Some("nats://127.0.0.1:4222".to_string());
            config.db.url = "postgres://127.0.0.1/connectors".to_string();
            config.guard.iam_url = "http://127.0.0.1:8080".to_string();
            config.guard.token_public_key = "key".to_string();
            config.iam.service_token = Some(Secret::new("token"));
            config.github.app_id = "app".to_string();
            config.github.installations = "42".to_string();
            config.github.triage_label = "triage".to_string();
            config.github.private_key = Some(Secret::new("pem"));
            config.github.webhook_secret = Some(Secret::new("secret"));
            config
        };
        let mut config = valid();
        config.retention.batch_size = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("batch_size"), "{error}");
        let mut config = valid();
        config.retention.orphan_grace_hours = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("orphan_grace_hours"), "{error}");
        valid().validate().expect("the defaults validate");
    }

    /// Catalog validation names the broken entry; the objects section names
    /// its own rule.
    #[test]
    fn catalog_and_objects_validation_bite() {
        // a minimally valid config, so the catalog rule is the one that bites
        let valid = || {
            let mut config = GithubConnectorConfig::default();
            config.events.nats_url = Some("nats://127.0.0.1:4222".to_string());
            config.db.url = "postgres://127.0.0.1/connectors".to_string();
            config.guard.iam_url = "http://127.0.0.1:8080".to_string();
            config.guard.token_public_key = "key".to_string();
            config.iam.service_token = Some(Secret::new("token"));
            config.github.app_id = "app".to_string();
            config.github.installations = "42".to_string();
            config.github.triage_label = "triage".to_string();
            config.github.private_key = Some(Secret::new("pem"));
            config.github.webhook_secret = Some(Secret::new("secret"));
            config
        };
        let mut config = valid();
        config.github.repositories.insert(
            "bad key".to_string(),
            RepositoryEntry {
                owner_repo: "octo/platform".to_string(),
                installation: 42,
                base_branch: "main".to_string(),
                import_issues: false,
            },
        );
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("bad key"), "{error}");

        let mut config = valid();
        config.github.repositories.insert(
            "platform".to_string(),
            RepositoryEntry {
                owner_repo: "not-a-slug".to_string(),
                installation: 42,
                base_branch: "main".to_string(),
                import_issues: false,
            },
        );
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("platform"), "{error}");
        assert!(error.contains("owner/repo"), "{error}");

        // a valid catalog passes
        let mut config = valid();
        config.github.repositories.insert(
            "platform".to_string(),
            RepositoryEntry {
                owner_repo: "octo/platform".to_string(),
                installation: 42,
                base_branch: "main".to_string(),
                import_issues: false,
            },
        );
        config.validate().expect("a valid catalog");

        for bad in ["owner/", "/repo", "a/b/c", ""] {
            let entry = RepositoryEntry {
                owner_repo: bad.to_string(),
                installation: 42,
                base_branch: "main".to_string(),
                import_issues: false,
            };
            assert!(entry.validate().is_err(), "{bad} is not an owner/repo slug");
        }
        let no_installation = RepositoryEntry {
            owner_repo: "octo/platform".to_string(),
            installation: 0,
            base_branch: "main".to_string(),
            import_issues: false,
        };
        assert!(no_installation.validate().is_err());
        let no_branch = RepositoryEntry {
            owner_repo: "octo/platform".to_string(),
            installation: 42,
            base_branch: " ".to_string(),
            import_issues: false,
        };
        assert!(no_branch.validate().is_err());

        for bad_prefix in ["", "/abs", "trail/", "a//b", "a/../b"] {
            let objects = ObjectsConfig {
                s3: None,
                change_set_prefix: bad_prefix.to_string(),
            };
            assert!(
                objects.validate().is_err(),
                "the prefix `{bad_prefix}` is refused"
            );
        }
        // an incomplete S3 section fails at boot, not at the first call
        let objects = ObjectsConfig {
            s3: Some(aioverload_shared::objects::ObjectStorageConfig::default()),
            change_set_prefix: "launcher".to_string(),
        };
        assert!(objects.validate().is_err());
    }

    /// The import opt-in (ADR-0035 §6): absent means false — adding a
    /// repository to the catalog never imports it — and the flag loads
    /// through the env layer exactly like the other catalog fields.
    #[test]
    fn the_import_opt_in_defaults_false_and_loads_from_env() -> SharedResult<()> {
        let entry: RepositoryEntry = serde_json::from_value(serde_json::json!({
            "owner_repo": "octo/platform",
            "installation": 42,
            "base_branch": "main",
        }))?;
        assert!(!entry.import_issues, "the opt-in defaults to false");

        let config = aioverload_shared::config::load_with_env::<GithubConnectorConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "GITHUB_CONNECTOR_",
                overrides: &[],
            },
            [
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__OWNER_REPO",
                    "octo/platform",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__INSTALLATION",
                    "42",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__BASE_BRANCH",
                    "main",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__PLATFORM__IMPORT_ISSUES",
                    "true",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__DOCS__OWNER_REPO",
                    "octo/docs",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__DOCS__INSTALLATION",
                    "42",
                ),
                (
                    "GITHUB_CONNECTOR_GITHUB__REPOSITORIES__DOCS__BASE_BRANCH",
                    "main",
                ),
            ],
        )?;
        let platform = config
            .github
            .repositories
            .get("platform")
            .expect("the platform entry");
        assert!(platform.import_issues);
        let docs = config
            .github
            .repositories
            .get("docs")
            .expect("the docs entry");
        assert!(!docs.import_issues, "the absent flag stays false");
        // the catalog resolution: exact owner_repo + installation
        let (key, entry) = config
            .github
            .catalog_entry(42, "octo/platform")
            .expect("the catalog match");
        assert_eq!(key, "platform");
        assert!(entry.import_issues);
        assert!(config.github.catalog_entry(42, "octo/unknown").is_none());
        assert!(config.github.catalog_entry(43, "octo/platform").is_none());
        Ok(())
    }

    /// Two import-enabled catalog entries on the same owner_repo +
    /// installation would make the import's repository_key resolution
    /// ambiguous: the boot refuses them. Aliasing without the opt-in stays
    /// allowed (the actions resolve by key).
    #[test]
    fn ambiguous_import_coordinates_are_refused_at_boot() {
        let valid = || {
            let mut config = GithubConnectorConfig::default();
            config.events.nats_url = Some("nats://127.0.0.1:4222".to_string());
            config.db.url = "postgres://127.0.0.1/connectors".to_string();
            config.guard.iam_url = "http://127.0.0.1:8080".to_string();
            config.guard.token_public_key = "key".to_string();
            config.iam.service_token = Some(Secret::new("token"));
            config.github.app_id = "app".to_string();
            config.github.installations = "42".to_string();
            config.github.triage_label = "triage".to_string();
            config.github.private_key = Some(Secret::new("pem"));
            config.github.webhook_secret = Some(Secret::new("secret"));
            config
        };
        let entry = |import_issues: bool| RepositoryEntry {
            owner_repo: "octo/platform".to_string(),
            installation: 42,
            base_branch: "main".to_string(),
            import_issues,
        };
        let mut config = valid();
        config
            .github
            .repositories
            .insert("one".to_string(), entry(true));
        config
            .github
            .repositories
            .insert("two".to_string(), entry(true));
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("ambiguous"), "{error}");
        assert!(error.contains("one"), "{error}");
        assert!(error.contains("two"), "{error}");

        // one importer beside a non-importing alias is unambiguous
        let mut config = valid();
        config
            .github
            .repositories
            .insert("one".to_string(), entry(true));
        config
            .github
            .repositories
            .insert("two".to_string(), entry(false));
        config.validate().expect("a single importer validates");

        // two non-importing aliases are the legacy shape, unchanged
        let mut config = valid();
        config
            .github
            .repositories
            .insert("one".to_string(), entry(false));
        config
            .github
            .repositories
            .insert("two".to_string(), entry(false));
        config.validate().expect("aliases without import validate");
    }

    /// The resolution among coordinate aliases (the R2 review's empirical
    /// case): `{alpha: false, beta: true}` on the same owner_repo +
    /// installation passes the boot validation (exactly one enabled
    /// entry), and the resolver must return BETA — the sorted-first
    /// non-importing alias must never shadow the importer, or the import
    /// is permanently ignored. Without any enabled alias the legacy
    /// sorted-first entry stands; the >1-enabled refusal is unchanged.
    #[test]
    fn the_catalog_resolution_prefers_the_import_enabled_alias() {
        let entry = |import_issues: bool| RepositoryEntry {
            owner_repo: "octo/platform".to_string(),
            installation: 42,
            base_branch: "main".to_string(),
            import_issues,
        };
        // the review's exact case: the mixed alias passes the boot
        // validation, and the importer resolves
        let mut config = GithubConnectorConfig::default();
        config.events.nats_url = Some("nats://127.0.0.1:4222".to_string());
        config.db.url = "postgres://127.0.0.1/connectors".to_string();
        config.guard.iam_url = "http://127.0.0.1:8080".to_string();
        config.guard.token_public_key = "key".to_string();
        config.iam.service_token = Some(Secret::new("token"));
        config.github.app_id = "app".to_string();
        config.github.installations = "42".to_string();
        config.github.triage_label = "triage".to_string();
        config.github.private_key = Some(Secret::new("pem"));
        config.github.webhook_secret = Some(Secret::new("secret"));
        config
            .github
            .repositories
            .insert("alpha".to_string(), entry(false));
        config
            .github
            .repositories
            .insert("beta".to_string(), entry(true));
        config
            .validate()
            .expect("one enabled entry among aliases validates");
        let (key, resolved) = config
            .github
            .catalog_entry(42, "octo/platform")
            .expect("the catalog match");
        assert_eq!(
            key, "beta",
            "the import-enabled alias wins, never the sorted-first shadow"
        );
        assert!(resolved.import_issues);

        // the importer sorted first resolves identically
        let mut config = GithubConfig::default();
        config.repositories.insert("alpha".to_string(), entry(true));
        config.repositories.insert("beta".to_string(), entry(false));
        let (key, _) = config
            .catalog_entry(42, "octo/platform")
            .expect("the catalog match");
        assert_eq!(key, "alpha");

        // no enabled alias: the legacy sorted-first fallback stands
        let mut config = GithubConfig::default();
        config
            .repositories
            .insert("alpha".to_string(), entry(false));
        config
            .repositories
            .insert("gamma".to_string(), entry(false));
        let (key, resolved) = config
            .catalog_entry(42, "octo/platform")
            .expect("the catalog match");
        assert_eq!(key, "alpha", "the sorted-first fallback is unchanged");
        assert!(
            !resolved.import_issues,
            "the opted-out determination is the alias-independent one"
        );

        // no coordinate match at all: None
        assert!(config.catalog_entry(42, "octo/unknown").is_none());
        assert!(config.catalog_entry(43, "octo/platform").is_none());
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair and never renders — the shared `BusConfig` path.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> SharedResult<()> {
        let load_with = |env: &[(&str, &str)]| {
            aioverload_shared::config::load_with_env::<GithubConnectorConfig, _, _, _>(
                aioverload_shared::config::ConfigRequest {
                    file: None,
                    env_prefix: "GITHUB_CONNECTOR_",
                    overrides: &[],
                },
                env.iter().copied(),
            )
        };

        let config = load_with(&[
            ("GITHUB_CONNECTOR_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
            ("GITHUB_CONNECTOR_EVENTS__NATS_USER", "github-connector"),
            (
                "GITHUB_CONNECTOR_EVENTS__NATS_PASSWORD",
                "sentinel-nats-secret",
            ),
        ])?;
        let options = config.events.bus_options(crate::github::SERVICE)?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some("github-connector"));
        assert_eq!(options.username.as_deref(), Some("github-connector"));
        assert_eq!(options.password.as_deref(), Some("sentinel-nats-secret"));
        let debug = format!("{:?}", config.events);
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        // defaults unchanged: no authentication
        let config = load_with(&[])?;
        assert_eq!(config.events.nats_user, None);
        assert_eq!(config.events.nats_password, None);
        assert_eq!(config.events.nats_credentials_file, None);

        // an incomplete pair is refused at config validation, before any
        // connection
        let config = load_with(&[("GITHUB_CONNECTOR_EVENTS__NATS_USER", "github-connector")])?;
        let error = config.events.validate().unwrap_err().to_string();
        assert!(error.contains("without a password"), "{error}");
        Ok(())
    }
}
