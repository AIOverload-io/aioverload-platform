//! The launcher's layered configuration and the harness registry as data.
//!
//! Two data layers drive every launch, and neither is code:
//!
//! - the **harness catalog** ([`CatalogConfig`]): committed `catalog/harnesses.toml`
//!   (with configured extras layered on top, merged by id) — every harness the
//!   launcher can run is an entry, dispatched dynamically by `kind`. Adding a
//!   harness is a catalog entry, never a branch (ADR-0005).
//! - the **launch profiles** ([`HarnessProfile`]): per-harness launch settings as
//!   layered config — model flags, allowed tools, credential environment, the
//!   delegated scopes the agent token carries, and the sandbox manifest the
//!   environment is created from. A new profile is a config entry, not code.
//!
//! Secrets never live in committed files: profile credentials ride the shared
//! layering (`LAUNCHER_PROFILES__CLAUDE_CODE__ENV__ANTHROPIC_API_KEY=...`, or a
//! config file with `0600` permissions) and flow from config into the sandbox
//! environment at launch time.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aioverload_sandbox::manifest::Manifest;
use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};

/// The default bind address of the launcher API.
pub const DEFAULT_BIND: &str = "127.0.0.1:8950";

/// The default committed harness catalog, relative to the repo root.
pub const DEFAULT_CATALOG_FILE: &str = "catalog/harnesses.toml";

/// Default iam read connect timeout, in milliseconds (two seconds).
pub const DEFAULT_IAM_CONNECT_TIMEOUT_MS: u64 = 2_000;

/// Default iam read timeout, in milliseconds (five seconds).
pub const DEFAULT_IAM_TIMEOUT_MS: u64 = 5_000;

/// Default delegated-agent ttl, in seconds (one hour): long enough for a
/// harness run, short enough to bound a leaked credential.
pub const DEFAULT_DELEGATION_TTL_SECS: u64 = 3_600;

/// Default per-run event count quota (ADR-0027 §6).
pub const DEFAULT_MAX_EVENTS_PER_STREAM: i64 = 50_000;

/// Default per-event payload quota, in bytes (256 KiB, ADR-0027 §6).
pub const DEFAULT_MAX_EVENT_PAYLOAD_BYTES: i64 = 262_144;

/// Default per-run total payload quota, in bytes (256 MiB, ADR-0027 §6).
pub const DEFAULT_MAX_STREAM_BYTES: i64 = 268_435_456;

/// Default retention sweep interval, in seconds (one hour, ADR-0027 §4).
pub const DEFAULT_RETENTION_INTERVAL_SECS: u64 = 3_600;

/// Default retention batch size: rows/objects per pass, per class.
pub const DEFAULT_RETENTION_BATCH_SIZE: i64 = 500;

/// Default tombstone grace, in days: the 410 window before a tombstone row
/// is hard-deleted (ADR-0027 §4).
pub const DEFAULT_TOMBSTONE_GRACE_DAYS: u32 = 7;

/// Default orphan grace, in hours: an object younger than this is never
/// touched (ADR-0027 §4).
pub const DEFAULT_ORPHAN_GRACE_HOURS: u64 = 24;

/// Default `run-output` class duration, in days (ADR-0027 §4).
pub const DEFAULT_RUN_OUTPUT_DAYS: u32 = 90;

/// Default `run-events` class duration, in days (ADR-0027 §4).
pub const DEFAULT_RUN_EVENTS_DAYS: u32 = 90;

/// Default `change-set` class duration, in days — the PR provenance record
/// keeps longer (ADR-0027 §4).
pub const DEFAULT_CHANGE_SET_DAYS: u32 = 365;

/// Default run-event row retention delay, in days (ADR-0027 §6).
pub const DEFAULT_EVENTS_RETENTION_TERMINAL_AFTER_DAYS: u32 = 90;

/// Default run-event purge batch size (ADR-0027 §6).
pub const DEFAULT_EVENTS_RETENTION_BATCH_SIZE: i64 = 1_000;

/// The daemon's full configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LauncherConfig {
    /// Where the launcher serves its API.
    #[serde(default)]
    pub http: HttpConfig,
    /// The run-state store (Postgres, SQL-first).
    #[serde(default)]
    pub db: DbConfig,
    /// The event backbone: lifecycle events and the guard's audit trail.
    #[serde(default)]
    pub events: EventsConfig,
    /// The iam service: delegation minting, NATS credentials, the guard's
    /// reads.
    #[serde(default)]
    pub iam: IamConfig,
    /// The sandbox service: environment creation, setup exec, teardown.
    #[serde(default)]
    pub sandbox: SandboxSection,
    /// The ours-harness session API (`POST /v0/sessions`).
    #[serde(default)]
    pub harness_api: HarnessApiConfig,
    /// The NATS command face: guarded, idempotent run commands.
    #[serde(default)]
    pub commands: CommandsConfig,
    /// The harness registry as data.
    #[serde(default)]
    pub catalog: CatalogConfig,
    /// Launch profiles, keyed by harness catalog id.
    #[serde(default)]
    pub profiles: BTreeMap<String, HarnessProfile>,
    /// Run artifacts (object storage), off when unset.
    #[serde(default)]
    pub artifacts: ArtifactsConfig,
    /// The per-run event quotas (ADR-0027 §6).
    #[serde(default)]
    pub events_quota: EventsQuotaConfig,
    /// The artifact retention (ADR-0027 §4): destructive, disabled by
    /// default — with the default config no row and no object is ever
    /// deleted.
    #[serde(default)]
    pub retention: RetentionConfig,
    /// The run-event row retention (ADR-0027 §6): opt-in, after terminal +
    /// delay, disabled by default.
    #[serde(default)]
    pub events_retention: EventsRetentionConfig,
    /// The guard settings: the platform token public key.
    #[serde(default)]
    pub guard: GuardConfig,
    /// The AgentDeployment composition: the bridge sidecar image and the
    /// deployment-facing coordinates injected into bridge specs.
    #[serde(default)]
    pub deployment: DeploymentConfig,
    /// This replica's stable identity and run-lease intervals (ADR-0039 §4).
    #[serde(default)]
    pub replica: aioverload_shared::replica::ReplicaConfig,
}

/// The AgentDeployment composition (ADR-0019): bridges run inside the
/// deployment's own network namespace, so the coordinates they dial usually
/// differ from the launcher's own — the overrides exist for that.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    /// The bridge container image, with a pinned tag — platform
    /// infrastructure, never caller-supplied (the bridge holds the
    /// deployment credential). Composing a deployment requires it.
    #[serde(default)]
    pub bridge_image: String,
    /// The bridge command; empty runs the image's default entrypoint.
    #[serde(default)]
    pub bridge_command: Vec<String>,
    /// The NATS URL injected into bridge specs; defaults to
    /// `events.nats_url` when unset.
    #[serde(default)]
    pub nats_url: Option<String>,
    /// The iam URL injected into bridge specs; defaults to `iam.url` when
    /// unset.
    #[serde(default)]
    pub iam_url: Option<String>,
}

/// A formatted config is a log line: the URLs may carry credentials and
/// never show; the unset state stays visible.
impl std::fmt::Debug for DeploymentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentConfig")
            .field("bridge_image", &self.bridge_image)
            .field("bridge_command", &self.bridge_command)
            .field("nats_url", &self.nats_url.as_ref().map(|_| "<redacted>"))
            .field("iam_url", &self.iam_url)
            .finish()
    }
}

/// Where the launcher serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Bind address, `IP:PORT`.
    #[serde(default = "default_bind")]
    pub bind: String,
}

/// Field default: [`DEFAULT_BIND`].
fn default_bind() -> String {
    DEFAULT_BIND.to_string()
}

// A manual Default, not derived: an entirely absent `[http]` section
// deserializes through `Default`, so it must match the serde field default
// above — a derived Default would blank the bind address.
impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            bind: DEFAULT_BIND.to_string(),
        }
    }
}

/// The Postgres connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// The connection URL, e.g. `postgres://user:pass@host:5432/launcher`.
    #[serde(default)]
    pub url: String,
}

/// A formatted config is a log line: the URL may carry credentials and
/// never shows; the unset state stays visible.
impl std::fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConfig")
            .field(
                "url",
                &if self.url.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

/// The event backbone: the bus URL plus the optional static authentication
/// of the launcher's bus identity (`nats_user`/`nats_password`, or
/// `nats_credentials_file` — never both). The one shared type in
/// `aioverload-events` carries the credential validation and the secret
/// redaction; the guard still requires the URL — the audit trail is not
/// optional.
pub use aioverload_events::bus::BusConfig as EventsConfig;

/// The iam service section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IamConfig {
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    #[serde(default)]
    pub url: String,
    /// Connect timeout for iam reads, in milliseconds.
    #[serde(default = "default_iam_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Total timeout for iam reads, in milliseconds.
    #[serde(default = "default_iam_timeout_ms")]
    pub timeout_ms: u64,
    /// How long the delegated agent token lives, in seconds (bounded by
    /// iam's delegation maximum).
    #[serde(default = "default_delegation_ttl_secs")]
    pub delegation_ttl_secs: u64,
    /// The scopes the delegation carries; the harness's NATS credentials
    /// derive their subjects from them.
    #[serde(default)]
    pub delegation_scopes: Vec<String>,
}

impl Default for IamConfig {
    fn default() -> Self {
        IamConfig {
            url: String::new(),
            connect_timeout_ms: DEFAULT_IAM_CONNECT_TIMEOUT_MS,
            timeout_ms: DEFAULT_IAM_TIMEOUT_MS,
            delegation_ttl_secs: DEFAULT_DELEGATION_TTL_SECS,
            delegation_scopes: Vec::new(),
        }
    }
}

/// Field default: [`DEFAULT_IAM_CONNECT_TIMEOUT_MS`].
fn default_iam_connect_timeout_ms() -> u64 {
    DEFAULT_IAM_CONNECT_TIMEOUT_MS
}

/// Field default: [`DEFAULT_IAM_TIMEOUT_MS`].
fn default_iam_timeout_ms() -> u64 {
    DEFAULT_IAM_TIMEOUT_MS
}

/// Field default: [`DEFAULT_DELEGATION_TTL_SECS`].
fn default_delegation_ttl_secs() -> u64 {
    DEFAULT_DELEGATION_TTL_SECS
}

/// The sandbox service section.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SandboxSection {
    /// The sandbox daemon base URL, e.g. `http://127.0.0.1:8900`.
    #[serde(default)]
    pub url: String,
    /// The launcher's own service credential: environment teardown after a
    /// run ends, the boot reconciler's cleanup, and — for NATS-face
    /// launches — the credential the pipeline's delegation mint and
    /// sandbox leg run with (the publisher's credential never crosses the
    /// bus, so the launcher drives with its own; the run still belongs to
    /// the verified publisher). The environment routes are owner-gated
    /// (ADR-0012), so the practical choice is an org-admin service
    /// identity, granted the delegation scopes.
    #[serde(default)]
    pub service_token: Option<String>,
    /// The launcher→sandbox transport: NATS commands (the default,
    /// ADR-0013) or the documented HTTP alternative. The streaming harness
    /// spawn stays HTTP either way — a long-lived NDJSON stream is not a
    /// command.
    #[serde(default)]
    pub transport: SandboxTransport,
}

/// A formatted config is a log line: the service token never shows, the
/// other fields stay readable.
impl std::fmt::Debug for SandboxSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxSection")
            .field("url", &self.url)
            .field(
                "service_token",
                &self.service_token.as_ref().map(|_| "<redacted>"),
            )
            .field("transport", &self.transport)
            .finish()
    }
}

/// The launcher→sandbox transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SandboxTransport {
    /// The sandbox's durable NATS command face (ADR-0013, the default).
    #[default]
    Nats,
    /// The documented HTTP alternative (interactive, latency-critical or
    /// streaming cases).
    Http,
}

/// The sandbox manifest for one launch: the profile's manifest (toolsets,
/// services, limits, network) with the per-run name and owner filled in.
///
/// # Errors
///
/// Returns an error when the composed manifest fails its own validation —
/// a profile without toolsets, an invalid name — before any environment
/// is created.
pub fn profile_manifest(
    profile: &HarnessProfile,
    run_id: uuid::Uuid,
    owner_id: uuid::Uuid,
) -> SharedResult<aioverload_sandbox::manifest::Manifest> {
    let manifest = Manifest {
        name: format!("run-{run_id}"),
        owner: owner_id.to_string(),
        toolsets: profile.manifest.toolsets.clone(),
        toolset_env: Default::default(),
        services: profile.manifest.services.clone(),
        limits: profile.manifest.limits,
        network: profile.manifest.network.clone(),
        bridge: None,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// The NATS command face configuration: the durable stream and the one
/// consumer group every instance shares (ADR-0016: one group per command
/// subject, ever).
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
    #[serde(default = "default_commands_group")]
    pub durable: String,
}

/// Field default: the command face serves by default.
fn default_commands_enabled() -> bool {
    true
}

/// Field default: [`crate::commands::DEFAULT_STREAM`].
fn default_commands_stream() -> String {
    crate::commands::DEFAULT_STREAM.to_string()
}

/// Field default: [`crate::commands::DEFAULT_GROUP`].
fn default_commands_group() -> String {
    crate::commands::DEFAULT_GROUP.to_string()
}

impl Default for CommandsConfig {
    fn default() -> Self {
        CommandsConfig {
            enabled: default_commands_enabled(),
            stream: default_commands_stream(),
            durable: default_commands_group(),
        }
    }
}

/// The ours-harness session API section.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessApiConfig {
    /// The harness daemon base URL, e.g. `http://127.0.0.1:8960`.
    #[serde(default)]
    pub url: String,
    /// The launcher's own credential against the harness daemon, used
    /// where no run credential reaches: the graceful session stop of a
    /// stopped run. The session routes are owner-gated (ADR-0012), so the
    /// practical choice is an org-admin service identity — the same shape
    /// as the sandbox's service token. Unset skips the graceful stop: the
    /// environment destroy stays the only stop, named in the log.
    #[serde(default)]
    pub service_token: Option<String>,
    /// How long the session-stop call may take before the stop falls back
    /// to the destroy, in milliseconds.
    #[serde(default = "default_stop_timeout_ms")]
    pub stop_timeout_ms: u64,
    /// The bounded grace the harness gets to wind a cancelled turn down
    /// before the environment is destroyed, in milliseconds.
    /// The bounded grace the harness gets to wind a cancelled turn down
    /// before the environment is destroyed, in milliseconds.
    #[serde(default = "default_stop_grace_ms")]
    pub stop_grace_ms: u64,
    /// The launcher→harness transport: NATS commands (the default,
    /// ADR-0013) or the documented HTTP alternative for synchronous calls.
    /// On this face the harness's sandbox tools carry no caller bearer, so
    /// they answer their honest no-credential error until the
    /// per-deployment credential lands — the limitation stays named, not
    /// routed around.
    #[serde(default)]
    pub transport: HarnessTransport,
    /// How long one `message` command may take — it awaits the whole turn —
    /// in milliseconds.
    #[serde(default = "default_message_timeout_ms")]
    pub message_timeout_ms: u64,
}

/// The launcher→harness transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HarnessTransport {
    /// The harness's durable NATS command face (ADR-0013, the default).
    #[default]
    Nats,
    /// The documented HTTP alternative (interactive, synchronous or
    /// streaming cases).
    Http,
}

/// Field default: five seconds.
fn default_stop_timeout_ms() -> u64 {
    5_000
}

/// Field default: two seconds.
fn default_stop_grace_ms() -> u64 {
    2_000
}

/// Field default: five minutes — a turn's bounded wait.
fn default_message_timeout_ms() -> u64 {
    300_000
}

impl Default for HarnessApiConfig {
    fn default() -> Self {
        HarnessApiConfig {
            url: String::new(),
            service_token: None,
            stop_timeout_ms: default_stop_timeout_ms(),
            stop_grace_ms: default_stop_grace_ms(),
            transport: HarnessTransport::default(),
            message_timeout_ms: default_message_timeout_ms(),
        }
    }
}

/// A formatted config is a log line: the service token never shows, the
/// other fields stay readable.
impl std::fmt::Debug for HarnessApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessApiConfig")
            .field("url", &self.url)
            .field(
                "service_token",
                &self.service_token.as_ref().map(|_| "<redacted>"),
            )
            .field("stop_timeout_ms", &self.stop_timeout_ms)
            .field("stop_grace_ms", &self.stop_grace_ms)
            .field("transport", &self.transport)
            .field("message_timeout_ms", &self.message_timeout_ms)
            .finish()
    }
}

impl HarnessApiConfig {
    /// The session-stop call's bound.
    #[must_use]
    pub fn stop_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.stop_timeout_ms)
    }

    /// The bounded wind-down grace after a cancelled turn.
    #[must_use]
    pub fn stop_grace(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.stop_grace_ms)
    }

    /// The `message` command's bound — it awaits the whole turn.
    #[must_use]
    pub fn message_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.message_timeout_ms)
    }
}

/// The guard section: the platform's token verification key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// iam's `token.signing_public_key` (base64). The signing secret never
    /// leaves iam; the launcher verifies with the public half only.
    #[serde(default)]
    pub token_public_key: String,
}

/// The harness catalog as data: the committed file plus configured extras.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    /// The committed catalog file to load; the default is
    /// [`DEFAULT_CATALOG_FILE`] relative to the current directory.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Extra harness entries (or overrides of the committed ones, merged by
    /// id).
    #[serde(default)]
    pub harnesses: Vec<HarnessEntry>,
}

/// One harness catalog entry: everything the registry needs to dispatch a
/// launch to an adapter — data, never code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HarnessEntry {
    /// Catalog id, referenced by launch requests and profiles.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// One-line description.
    pub description: String,
    /// The adapter that drives this harness: `ours`, `acp`, `claude-cli`,
    /// `codex-cli` or `pi-rpc`.
    pub kind: crate::harnesses::HarnessKind,
    /// The wire/output protocol the adapter parses.
    pub protocol: String,
    /// The harness executable spawned inside the sandbox environment; empty
    /// for `ours` (the session API is called over HTTP instead).
    #[serde(default)]
    pub command: String,
    /// Fixed arguments; `{prompt}` marks where the launch prompt goes.
    #[serde(default)]
    pub args: Vec<String>,
    /// Non-secret environment variables set for the harness process.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Informational capabilities, surfaced by `GET /v0/harnesses`.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl HarnessEntry {
    /// Whether this harness speaks the Agent Client Protocol.
    #[must_use]
    pub fn speaks_acp(&self) -> bool {
        self.protocol == "acp"
    }
}

/// One launch profile: the per-harness settings a launch composes with its
/// catalog entry. Keyed by harness id in the config's `profiles` map.
#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessProfile {
    /// Extra arguments appended to the catalog entry's command (model,
    /// permission and effort flags — data, not adapter code).
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Environment variables set for the harness process; credentials ride
    /// the shared config layering and never live in committed files.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Setup commands run inside the environment before the harness spawns
    /// (installing the harness CLI, warming caches).
    #[serde(default)]
    pub setup_commands: Vec<String>,
    /// The scopes the delegated agent token carries, when the profile
    /// narrows the global `iam.delegation_scopes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_scopes: Option<Vec<String>>,
    /// The model provider profile the session names (an id of the
    /// harness's model catalog), e.g. `mistral`; defaults to the harness
    /// catalog id when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_profile: Option<String>,
    /// The model within the provider profile, e.g. `mistral-small-latest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The tool names the session declares; the harness resolves them
    /// against its tool catalog and gates every call.
    #[serde(default)]
    pub tools: Vec<String>,
    /// The sandbox environment the harness runs in: toolsets, attached
    /// services, limits, network — `name` and `owner` are set per launch.
    #[serde(default)]
    pub manifest: ProfileManifest,
}

/// A formatted config is a log line: the environment values may carry
/// provider credentials and never show — the keys stay readable.
impl std::fmt::Debug for HarnessProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env: BTreeMap<&String, &str> = self.env.keys().map(|key| (key, "<redacted>")).collect();
        f.debug_struct("HarnessProfile")
            .field("extra_args", &self.extra_args)
            .field("env", &env)
            .field("setup_commands", &self.setup_commands)
            .field("delegation_scopes", &self.delegation_scopes)
            .field("provider_profile", &self.provider_profile)
            .field("model", &self.model)
            .field("tools", &self.tools)
            .field("manifest", &self.manifest)
            .finish()
    }
}

/// The environment half of a profile: the manifest's toolsets, attached
/// services, limits and network policy. The per-launch name and owner are
/// filled in by [`profile_manifest`] — a profile never names them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProfileManifest {
    /// Toolset catalog ids to install, in order; the first is the primary
    /// container where the harness runs.
    #[serde(default)]
    pub toolsets: Vec<String>,
    /// Attached-service catalog ids with their per-environment options.
    #[serde(default)]
    pub services: Vec<aioverload_sandbox::manifest::ServiceRequest>,
    /// CPU, memory and process limits for every container.
    #[serde(default)]
    pub limits: aioverload_sandbox::manifest::ResourceLimits,
    /// The no-egress-by-default network policy: the hosts the environment
    /// may reach.
    #[serde(default)]
    pub network: aioverload_sandbox::manifest::NetworkPolicy,
}

/// Run artifacts: the S3-compatible object store section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsConfig {
    /// The S3-compatible storage; artifacts are skipped when unset.
    #[serde(default)]
    pub s3: Option<aioverload_shared::objects::ObjectStorageConfig>,
    /// Key prefix inside the bucket, e.g. `launcher`.
    #[serde(default = "default_artifacts_prefix")]
    pub prefix: String,
}

/// Field default: `launcher`.
fn default_artifacts_prefix() -> String {
    "launcher".to_string()
}

// A manual Default, not derived: an entirely absent `[artifacts]` section
// deserializes through `Default`, so it must match the serde field default
// above — a derived Default would blank the key prefix.
impl Default for ArtifactsConfig {
    fn default() -> Self {
        ArtifactsConfig {
            s3: None,
            prefix: default_artifacts_prefix(),
        }
    }
}

/// The per-run event quotas of ADR-0027 §6: the append rides the run row's
/// counters, so a runaway harness can never grow `run_events` without
/// bound — the refusal is explicit and terminal (the run fails naming the
/// limit), never a silent drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsQuotaConfig {
    /// The maximum number of events one run may record.
    #[serde(default = "default_max_events_per_stream")]
    pub max_events_per_stream: i64,
    /// The maximum payload of one event, in bytes.
    #[serde(default = "default_max_event_payload_bytes")]
    pub max_event_payload_bytes: i64,
    /// The maximum total payload bytes one run may record.
    #[serde(default = "default_max_stream_bytes")]
    pub max_stream_bytes: i64,
}

/// Field default: [`DEFAULT_MAX_EVENTS_PER_STREAM`].
fn default_max_events_per_stream() -> i64 {
    DEFAULT_MAX_EVENTS_PER_STREAM
}

/// Field default: [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`].
fn default_max_event_payload_bytes() -> i64 {
    DEFAULT_MAX_EVENT_PAYLOAD_BYTES
}

/// Field default: [`DEFAULT_MAX_STREAM_BYTES`].
fn default_max_stream_bytes() -> i64 {
    DEFAULT_MAX_STREAM_BYTES
}

// A manual Default, not derived: an entirely absent `[events_quota]`
// section deserializes through `Default`, so it must match the serde field
// defaults above — a derived Default would zero every limit.
impl Default for EventsQuotaConfig {
    fn default() -> Self {
        EventsQuotaConfig {
            max_events_per_stream: DEFAULT_MAX_EVENTS_PER_STREAM,
            max_event_payload_bytes: DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
        }
    }
}

/// The artifact retention of ADR-0027 §4: destructive, disabled by default.
/// With the default config no row and no object is ever deleted — the
/// master switch defaults to off, and the sweep's first pass runs only
/// after one full interval, so a boot never destroys data.
///
/// The active-work protection is realizable without any cross-service
/// read: the sweep only ever selects artifacts of terminal runs (its own
/// `runs` table), and the class durations exceed every consumer workflow's
/// deadline by two orders of magnitude — the longest committed definition,
/// `story-implementation`, has `deadline_secs = 5400` while the shipped
/// durations start at 90 days. **The invariant an operator must keep: a
/// class duration must exceed the longest consumer workflow's deadline.**
/// A class duration of `0` keeps that class forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// The master switch — default keep-forever. Only consulted for new
    /// uploads' `expires_at` and for the sweep loops; nothing destructive
    /// runs while it is off.
    #[serde(default)]
    pub enabled: bool,
    /// How often the sweep runs, in seconds; `0` disables the loop
    /// entirely (the first pass included).
    #[serde(default = "default_retention_interval_secs")]
    pub interval_secs: u64,
    /// Rows/objects per pass, per class.
    #[serde(default = "default_retention_batch_size")]
    pub batch_size: i64,
    /// The 410 window before a tombstone row is hard-deleted, in days.
    #[serde(default = "default_tombstone_grace_days")]
    pub tombstone_grace_days: u32,
    /// Never touch objects younger than this, in hours — an in-flight
    /// upload (object put, row pending) is always younger than the grace.
    /// Must be positive: a zero grace could delete an upload in flight,
    /// so the boot validation refuses it.
    #[serde(default = "default_orphan_grace_hours")]
    pub orphan_grace_hours: u64,
    /// The `run-output` class duration, in days; `0` keeps the class
    /// forever. Must exceed the longest consumer workflow's deadline.
    #[serde(default = "default_run_output_days")]
    pub run_output_days: u32,
    /// The `run-events` class duration, in days; `0` keeps the class
    /// forever. Must exceed the longest consumer workflow's deadline.
    #[serde(default = "default_run_events_days")]
    pub run_events_days: u32,
    /// The `change-set` class duration, in days; `0` keeps the class
    /// forever. The PR provenance record keeps longer by default.
    #[serde(default = "default_change_set_days")]
    pub change_set_days: u32,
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

/// Field default: [`DEFAULT_RUN_OUTPUT_DAYS`].
fn default_run_output_days() -> u32 {
    DEFAULT_RUN_OUTPUT_DAYS
}

/// Field default: [`DEFAULT_RUN_EVENTS_DAYS`].
fn default_run_events_days() -> u32 {
    DEFAULT_RUN_EVENTS_DAYS
}

/// Field default: [`DEFAULT_CHANGE_SET_DAYS`].
fn default_change_set_days() -> u32 {
    DEFAULT_CHANGE_SET_DAYS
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
            run_output_days: DEFAULT_RUN_OUTPUT_DAYS,
            run_events_days: DEFAULT_RUN_EVENTS_DAYS,
            change_set_days: DEFAULT_CHANGE_SET_DAYS,
        }
    }
}

impl RetentionConfig {
    /// The configured duration of one retention class, consulted only when
    /// the master switch is on. `None` keeps the class forever — retention
    /// disabled, an unknown class, or a class duration of `0`.
    #[must_use]
    pub fn class_duration(&self, retention_class: &str) -> Option<chrono::Duration> {
        if !self.enabled {
            return None;
        }
        let days = match retention_class {
            crate::artifacts::CLASS_RUN_OUTPUT => self.run_output_days,
            crate::artifacts::CLASS_RUN_EVENTS => self.run_events_days,
            crate::artifacts::CLASS_CHANGE_SET => self.change_set_days,
            _ => 0,
        };
        (days > 0).then(|| chrono::Duration::days(i64::from(days)))
    }
}

/// The run-event row retention of ADR-0027 §6: opt-in, after terminal +
/// delay, in bounded batches. The `runs` rows, the artifacts and the
/// command journals (the idempotence authority, not history) are never
/// selected, and the per-run event counters stay historical.
///
/// The honesty caveat is the ADR's own, verbatim: the event-log artifact
/// is a **best-effort** archive (the upload warns and finalizes on
/// failure), so an operator enabling this purge accepts that the
/// `run_events` rows may be the only complete copy of a run's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsRetentionConfig {
    /// The master switch — default keep-forever. Enabling accepts that the
    /// purged rows may be the only complete copy: the event-log artifact
    /// is a best-effort archive (ADR-0027 §6).
    #[serde(default)]
    pub enabled: bool,
    /// Delete only events of runs terminal for at least this long, in
    /// days — comfortably past every consumer workflow's deadline.
    #[serde(default = "default_events_retention_terminal_after_days")]
    pub terminal_after_days: u32,
    /// Rows per pass.
    #[serde(default = "default_events_retention_batch_size")]
    pub batch_size: i64,
    /// How often the sweep runs, in seconds; `0` disables the loop
    /// entirely (the first pass included).
    #[serde(default = "default_retention_interval_secs")]
    pub interval_secs: u64,
}

/// Field default: [`DEFAULT_EVENTS_RETENTION_TERMINAL_AFTER_DAYS`].
fn default_events_retention_terminal_after_days() -> u32 {
    DEFAULT_EVENTS_RETENTION_TERMINAL_AFTER_DAYS
}

/// Field default: [`DEFAULT_EVENTS_RETENTION_BATCH_SIZE`].
fn default_events_retention_batch_size() -> i64 {
    DEFAULT_EVENTS_RETENTION_BATCH_SIZE
}

// A manual Default, not derived: an entirely absent `[events_retention]`
// section deserializes through `Default`, so it must match the serde field
// defaults above — a derived Default would zero the delay and the batch.
impl Default for EventsRetentionConfig {
    fn default() -> Self {
        EventsRetentionConfig {
            enabled: false,
            terminal_after_days: DEFAULT_EVENTS_RETENTION_TERMINAL_AFTER_DAYS,
            batch_size: DEFAULT_EVENTS_RETENTION_BATCH_SIZE,
            interval_secs: DEFAULT_RETENTION_INTERVAL_SECS,
        }
    }
}

/// The assembled harness registry: the committed catalog plus configured
/// extras, merged by id, ready for dynamic dispatch.
#[derive(Debug, Clone, PartialEq)]
pub struct HarnessRegistry {
    entries: BTreeMap<String, HarnessEntry>,
}

impl HarnessRegistry {
    /// Assembles the registry from the committed catalog file plus extras.
    ///
    /// # Errors
    ///
    /// Returns an error when the catalog file is missing or malformed, or an
    /// entry is incomplete (no id, or an unknown adapter kind).
    pub fn assemble(config: &CatalogConfig) -> SharedResult<Self> {
        let mut entries = BTreeMap::new();
        let file = config
            .file
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CATALOG_FILE));
        let committed = read_catalog_file(&file).map_err(|e| {
            format!(
                "the harness catalog {} failed to load: {e}",
                file_display(&file)
            )
        })?;
        for entry in committed {
            entries.insert(entry.id.clone(), entry);
        }
        for entry in &config.harnesses {
            entries.insert(entry.id.clone(), entry.clone());
        }
        if entries.is_empty() {
            return Err("the harness catalog is empty: no harness can be launched".into());
        }
        for (id, entry) in &entries {
            if entry.command.trim().is_empty() && entry.kind != crate::harnesses::HarnessKind::Ours
            {
                return Err(format!(
                    "the harness `{id}` has no command: only the ours harness runs without one"
                )
                .into());
            }
        }
        Ok(HarnessRegistry { entries })
    }

    /// Every entry, in stable id order.
    #[must_use]
    pub fn entries(&self) -> Vec<HarnessEntry> {
        self.entries.values().cloned().collect()
    }

    /// One entry by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&HarnessEntry> {
        self.entries.get(id)
    }
}

/// Reads one catalog file (TOML, `[[harness]]` array).
fn read_catalog_file(path: &Path) -> SharedResult<Vec<HarnessEntry>> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read it: {e}"))?;
    let parsed: CatalogFile = toml::from_str(&raw).map_err(|e| format!("cannot parse it: {e}"))?;
    Ok(parsed.harness)
}

/// The on-disk catalog shape.
#[derive(Debug, Deserialize)]
struct CatalogFile {
    harness: Vec<HarnessEntry>,
}

/// The path as shown in errors, relative when possible.
fn file_display(path: &Path) -> std::borrow::Cow<'_, str> {
    std::borrow::Cow::from(path.display().to_string())
}

impl LauncherConfig {
    /// Loads the launcher configuration the shared way: defaults <- config
    /// file (`--config`, `.toml` or `.json`) <- `LAUNCHER_` env vars <- `--set`
    /// overrides.
    ///
    /// # Errors
    ///
    /// Returns an error when a config file is missing or malformed, or an
    /// override targets a key this struct does not have.
    pub fn load(file: Option<&Path>, overrides: &[(String, String)]) -> SharedResult<Self> {
        aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
            file,
            env_prefix: "LAUNCHER_",
            overrides,
        })
    }

    /// Validates the assembled configuration: the pieces the guard and the
    /// pipeline cannot run without.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate(&self) -> SharedResult<()> {
        self.replica.validate()?;
        if self.events.nats_url.is_none() {
            return Err(
                "events.nats_url is required: the guard's audit trail travels on the event bus, and an allow that cannot be audited is withdrawn"
                    .into(),
            );
        }
        self.events.validate()?;
        if self.db.url.trim().is_empty() {
            return Err("db.url is required: run state lives in Postgres".into());
        }
        if self.iam.url.trim().is_empty() {
            return Err(
                "iam.url is required: delegations and NATS credentials are minted by iam".into(),
            );
        }
        if self.guard.token_public_key.trim().is_empty() {
            return Err(
                "guard.token_public_key is required: tokens are verified against iam's public key"
                    .into(),
            );
        }
        if self.sandbox.url.trim().is_empty() {
            return Err("sandbox.url is required: launches create sandbox environments".into());
        }
        if matches!(self.sandbox.transport, SandboxTransport::Nats)
            && self.sandbox.service_token.is_none()
        {
            return Err(
                "sandbox.service_token is required when sandbox.transport is \"nats\": the NATS leg proves every command with the launcher's service identity (the environment owner), and the NATS-face pipeline mints delegations with it"
                    .into(),
            );
        }
        if self.iam.delegation_scopes.is_empty() {
            return Err(
                "iam.delegation_scopes is required: the delegated agent token carries a strictly smaller subset of the caller's scopes — name at least one"
                    .into(),
            );
        }
        if self.profiles.is_empty() {
            return Err(
                "profiles is required: every launch needs at least one harness profile".into(),
            );
        }
        // the event quotas bound the append-only stream (ADR-0027 §6): a
        // non-positive limit records nothing, ever — a misconfiguration,
        // refused here rather than discovered at the first launch
        if self.events_quota.max_events_per_stream <= 0 {
            return Err("events_quota.max_events_per_stream must be positive".into());
        }
        if self.events_quota.max_event_payload_bytes <= 0 {
            return Err("events_quota.max_event_payload_bytes must be positive".into());
        }
        if self.events_quota.max_stream_bytes <= 0 {
            return Err("events_quota.max_stream_bytes must be positive".into());
        }
        // the retention batches bound every destructive pass (ADR-0027
        // §4/§6): a non-positive batch selects nothing, ever — a
        // misconfiguration, refused here rather than discovered at the
        // first sweep
        if self.retention.batch_size <= 0 {
            return Err("retention.batch_size must be positive".into());
        }
        // a zero orphan grace could delete an object whose upload is
        // still in flight (the put landed, the row is pending): the grace
        // must be positive — how positive stays the operator's config
        if self.retention.orphan_grace_hours == 0 {
            return Err(
                "retention.orphan_grace_hours must be positive: a zero grace could delete an object whose upload is still in flight"
                    .into(),
            );
        }
        if self.events_retention.batch_size <= 0 {
            return Err("events_retention.batch_size must be positive".into());
        }
        // the ours harness requires a model at session creation (its
        // session API names `model` a required field) — refuse the profile
        // here, at config time, instead of failing the first launch late
        let registry = HarnessRegistry::assemble(&self.catalog)?;
        for (key, profile) in &self.profiles {
            let Some(entry) = registry.get(key) else {
                continue;
            };
            if entry.kind == crate::harnesses::HarnessKind::Ours
                && profile
                    .model
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(format!(
                    "the launch profile `{key}` drives the ours harness, whose session API requires a model at creation — set `model` on the profile (e.g. model = \"mistral-small-latest\")"
                )
                    .into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::HarnessKind;

    fn config_toml() -> String {
        r#"
[http]
bind = "127.0.0.1:8950"

[db]
url = "postgres://postgres:postgres@127.0.0.1:5432/launcher"

[events]
nats_url = "nats://127.0.0.1:4222"

[iam]
url = "http://127.0.0.1:8080"
delegation_scopes = ["events.harness"]

[guard]
token_public_key = "a2V5"

[sandbox]
url = "http://127.0.0.1:8900"
service_token = "v4.public.service"

[profiles.default]
extra_args = ["--model", "sonnet"]
env = { "ANTHROPIC_API_KEY" = "sk-test" }
delegation_scopes = ["events.harness"]
[profiles.default.manifest]
toolsets = ["node"]
"#
        .to_string()
    }

    /// The committed catalog parses: every researched harness is present, with
    /// the exact researched flags.
    #[test]
    fn the_committed_catalog_parses_with_the_researched_flags() -> SharedResult<()> {
        let registry = HarnessRegistry::assemble(&CatalogConfig::default())?;
        let entries = registry.entries();
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        for expected in [
            "ours",
            "claude-code",
            "codex",
            "pi",
            "vibe",
            "kimi",
            "opencode",
        ] {
            assert!(
                ids.contains(&expected),
                "the catalog must carry `{expected}`"
            );
        }
        let claude = registry.get("claude-code").expect("claude-code");
        assert_eq!(claude.kind, HarnessKind::ClaudeCli);
        assert_eq!(
            claude.args,
            [
                "-p".to_string(),
                "{prompt}".to_string(),
                "--bare".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string()
            ],
            "the curated claude flags are the researched ones"
        );
        assert!(!claude.speaks_acp());
        let codex = registry.get("codex").expect("codex");
        assert_eq!(codex.args.first().map(String::as_str), Some("exec"));
        assert!(codex.args.contains(&"--json".to_string()));
        let pi = registry.get("pi").expect("pi");
        assert_eq!(
            pi.args,
            [
                "--mode".to_string(),
                "rpc".to_string(),
                "--no-session".to_string()
            ]
        );
        let kimi = registry.get("kimi").expect("kimi");
        assert_eq!(kimi.kind, HarnessKind::Acp);
        assert!(kimi.speaks_acp());
        assert_eq!(kimi.command, "kimi");
        assert_eq!(kimi.args, ["acp".to_string()]);
        Ok(())
    }

    /// Configured extras override committed entries by id.
    #[test]
    fn extras_layer_over_the_committed_catalog() -> SharedResult<()> {
        let mut catalog = CatalogConfig::default();
        catalog.harnesses.push(HarnessEntry {
            id: "kimi".to_string(),
            name: "Kimi (pinned build)".to_string(),
            description: "overridden".to_string(),
            kind: HarnessKind::Acp,
            protocol: "acp".to_string(),
            command: "/opt/kimi/bin/kimi".to_string(),
            args: vec!["acp".to_string()],
            env: BTreeMap::new(),
            capabilities: vec!["acp".to_string()],
        });
        let registry = HarnessRegistry::assemble(&catalog)?;
        let kimi = registry.get("kimi").expect("the override wins");
        assert_eq!(kimi.command, "/opt/kimi/bin/kimi");
        assert_eq!(
            registry.entries().len(),
            7,
            "seven harnesses, no duplicates"
        );
        Ok(())
    }

    /// A catalog that names no command for a spawned harness refuses to load.
    #[test]
    fn a_spawned_harness_without_a_command_refuses() {
        let mut catalog = CatalogConfig::default();
        catalog.harnesses.push(HarnessEntry {
            id: "broken".to_string(),
            name: "broken".to_string(),
            description: String::new(),
            kind: HarnessKind::Acp,
            protocol: "acp".to_string(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            capabilities: Vec::new(),
        });
        let error = HarnessRegistry::assemble(&catalog).unwrap_err().to_string();
        assert!(
            error.contains("no command") && error.contains("broken"),
            "the error names the entry: {error}"
        );
    }

    /// The layered config parses with profiles, manifest and artifacts.
    #[test]
    fn the_layered_config_parses() -> SharedResult<()> {
        let file =
            std::env::temp_dir().join(format!("launcher-config-{}.toml", uuid::Uuid::now_v7()));
        std::fs::write(&file, config_toml())?;
        let config = LauncherConfig::load(Some(&file), &[])?;
        config.validate()?;
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(
            config.iam.delegation_scopes,
            vec!["events.harness".to_string()]
        );
        let profile = config.profiles.get("default").expect("the profile");
        assert_eq!(
            profile.extra_args,
            vec!["--model".to_string(), "sonnet".to_string()]
        );
        assert_eq!(profile.manifest.toolsets, vec!["node".to_string()]);
        assert_eq!(
            profile.env.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-test")
        );
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// An ours profile without a model refuses at config time: the
    /// harness session API requires `model` at creation, and failing the
    /// validation here beats failing the first launch at the session.
    #[test]
    fn an_ours_profile_without_a_model_refuses_early() -> SharedResult<()> {
        let file =
            std::env::temp_dir().join(format!("launcher-ours-{}.toml", uuid::Uuid::now_v7()));
        std::fs::write(
            &file,
            r#"
[events]
nats_url = "nats://127.0.0.1:4222"
[db]
url = "postgres://postgres:postgres@127.0.0.1:5432/launcher"
[iam]
url = "http://127.0.0.1:8080"
delegation_scopes = ["events.harness"]
[guard]
token_public_key = "a2V5"
[sandbox]
url = "http://127.0.0.1:8900"
service_token = "v4.public.service"

[profiles.ours]
[profiles.ours.manifest]
toolsets = ["shell"]
"#,
        )?;
        let mut config = LauncherConfig::load(Some(&file), &[])?;

        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("`ours`") && error.contains("model"),
            "the error names the profile and the fix: {error}"
        );

        // a model satisfies the check
        config
            .profiles
            .get_mut("ours")
            .expect("the ours profile")
            .model = Some("mistral-small-latest".to_string());
        config.validate().expect("the model satisfies the check");

        // profiles for other harness kinds need no model
        config.catalog.harnesses.push(HarnessEntry {
            id: "fake-acp".to_string(),
            name: "a fake acp harness".to_string(),
            description: "for the validation matrix".to_string(),
            kind: HarnessKind::Acp,
            protocol: "acp".to_string(),
            command: "/bin/fake-acp".to_string(),
            args: Vec::new(),
            env: Default::default(),
            capabilities: Vec::new(),
        });
        let mut fake_profile = HarnessProfile::default();
        fake_profile.manifest.toolsets = vec!["shell".to_string()];
        config.profiles.insert("fake-acp".to_string(), fake_profile);
        config
            .validate()
            .expect("only the ours harness needs a model");
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// Config sections the layers leave out — entirely or partially — keep
    /// their documented defaults: an absent section deserializes through the
    /// matching `Default`, a partial one through the serde field defaults.
    #[test]
    fn missing_sections_keep_their_documented_defaults() -> SharedResult<()> {
        let config = aioverload_shared::config::load_with_env::<LauncherConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "LAUNCHER_",
                overrides: &[],
            },
            std::iter::empty::<(&str, &str)>(),
        )?;
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(
            config.iam.connect_timeout_ms,
            DEFAULT_IAM_CONNECT_TIMEOUT_MS
        );
        assert_eq!(config.iam.timeout_ms, DEFAULT_IAM_TIMEOUT_MS);
        assert_eq!(config.iam.delegation_ttl_secs, DEFAULT_DELEGATION_TTL_SECS);
        assert_eq!(config.artifacts.prefix, "launcher");
        assert_eq!(config.commands.stream, crate::commands::DEFAULT_STREAM);
        assert_eq!(config.harness_api.stop_timeout_ms, 5_000);
        // the ADR-0027 §6 quota defaults, through the layered loader
        assert_eq!(config.events_quota.max_events_per_stream, 50_000);
        assert_eq!(config.events_quota.max_event_payload_bytes, 262_144);
        assert_eq!(config.events_quota.max_stream_bytes, 268_435_456);
        // the ADR-0027 §4/§6 retention defaults: destructive retention is
        // off, the durations and graces are the documented conservative ones
        assert!(!config.retention.enabled);
        assert_eq!(config.retention.interval_secs, 3_600);
        assert_eq!(config.retention.batch_size, 500);
        assert_eq!(config.retention.tombstone_grace_days, 7);
        assert_eq!(config.retention.orphan_grace_hours, 24);
        assert_eq!(config.retention.run_output_days, 90);
        assert_eq!(config.retention.run_events_days, 90);
        assert_eq!(config.retention.change_set_days, 365);
        assert!(!config.events_retention.enabled);
        assert_eq!(config.events_retention.terminal_after_days, 90);
        assert_eq!(config.events_retention.batch_size, 1_000);
        assert_eq!(config.events_retention.interval_secs, 3_600);

        let file =
            std::env::temp_dir().join(format!("launcher-partial-{}.toml", uuid::Uuid::now_v7()));
        std::fs::write(
            &file,
            "[iam]\nurl = \"http://127.0.0.1:8080\"\n\n[artifacts.s3]\nbucket = \"runs\"\n",
        )?;
        let config = LauncherConfig::load(Some(&file), &[])?;
        assert_eq!(config.iam.url, "http://127.0.0.1:8080");
        assert_eq!(
            config.iam.connect_timeout_ms,
            DEFAULT_IAM_CONNECT_TIMEOUT_MS
        );
        assert_eq!(config.iam.timeout_ms, DEFAULT_IAM_TIMEOUT_MS);
        // a partially present `[artifacts]` keeps the documented key prefix
        assert_eq!(config.artifacts.prefix, "launcher");
        assert_eq!(
            config.artifacts.s3.as_ref().map(|s3| s3.bucket.as_str()),
            Some("runs")
        );
        std::fs::remove_file(&file).ok();
        Ok(())
    }

    /// Validation names the first missing piece.
    #[test]
    fn validation_names_missing_pieces() {
        let mut config = LauncherConfig::default();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("events.nats_url"), "{error}");
        config.events.nats_url = Some("nats://127.0.0.1:4222".into());
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("db.url"), "{error}");
        config.db.url = "postgres://x".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("iam.url"), "{error}");
        config.iam.url = "http://127.0.0.1:8080".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("token_public_key"), "{error}");
        config.guard.token_public_key = "a2V5".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("sandbox.url"), "{error}");
        config.sandbox.url = "http://127.0.0.1:8900".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("service_token"), "{error}");
        config.sandbox.service_token = Some("v4.public.service".into());
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("delegation_scopes"), "{error}");
        config.iam.delegation_scopes = vec!["events.harness".into()];
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("profiles"), "{error}");
        config
            .profiles
            .insert("default".to_string(), HarnessProfile::default());
        config.validate().expect("complete now");
        // a non-positive quota records nothing, ever: refused at config time
        config.events_quota.max_events_per_stream = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("events_quota.max_events_per_stream"),
            "{error}"
        );
        config.events_quota.max_events_per_stream = 50_000;
        config.events_quota.max_event_payload_bytes = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("events_quota.max_event_payload_bytes"),
            "{error}"
        );
        config.events_quota.max_event_payload_bytes = 262_144;
        config.events_quota.max_stream_bytes = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("events_quota.max_stream_bytes"), "{error}");
        config.events_quota.max_stream_bytes = 268_435_456;
        // a non-positive retention batch selects nothing, ever: refused at
        // config time, exactly like the quotas
        config.retention.batch_size = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("retention.batch_size"), "{error}");
        config.retention.batch_size = 500;
        // a zero orphan grace could delete an upload in flight: refused
        // at boot with a named error — the minimal positive grace stays
        // the operator's config
        config.retention.orphan_grace_hours = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("retention.orphan_grace_hours"), "{error}");
        config.retention.orphan_grace_hours = 1;
        config.validate().expect("a positive grace is accepted");
        config.events_retention.batch_size = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("events_retention.batch_size"), "{error}");
    }

    /// The retention classes resolve their durations only when the master
    /// switch is on, and a class duration of 0 keeps the class forever —
    /// the conservative reading of ADR-0027 §4.
    #[test]
    fn the_retention_classes_resolve_their_durations() {
        let disabled = RetentionConfig::default();
        assert_eq!(
            disabled.class_duration(crate::artifacts::CLASS_RUN_OUTPUT),
            None
        );
        let enabled = RetentionConfig {
            enabled: true,
            ..RetentionConfig::default()
        };
        assert_eq!(
            enabled.class_duration(crate::artifacts::CLASS_RUN_OUTPUT),
            Some(chrono::Duration::days(90))
        );
        assert_eq!(
            enabled.class_duration(crate::artifacts::CLASS_RUN_EVENTS),
            Some(chrono::Duration::days(90))
        );
        assert_eq!(
            enabled.class_duration(crate::artifacts::CLASS_CHANGE_SET),
            Some(chrono::Duration::days(365))
        );
        assert_eq!(enabled.class_duration("no-such-class"), None);
        let zeroed = RetentionConfig {
            enabled: true,
            run_output_days: 0,
            ..RetentionConfig::default()
        };
        assert_eq!(
            zeroed.class_duration(crate::artifacts::CLASS_RUN_OUTPUT),
            None
        );
        assert_eq!(
            zeroed.class_duration(crate::artifacts::CLASS_CHANGE_SET),
            Some(chrono::Duration::days(365))
        );
    }

    /// The service tokens never show in a Debug dump — a formatted config
    /// is a log line, and secrets never ride logs — while the non-secret
    /// fields stay readable and the unset state stays visible.
    #[test]
    fn the_service_tokens_are_redacted_in_debug() {
        let sandbox = SandboxSection {
            url: "http://127.0.0.1:8900".to_string(),
            service_token: Some("sentinel-sandbox-secret".to_string()),
            transport: SandboxTransport::Nats,
        };
        let debug = format!("{sandbox:?}");
        assert!(!debug.contains("sentinel-sandbox-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(debug.contains("http://127.0.0.1:8900"), "{debug}");

        let harness = HarnessApiConfig {
            url: "http://127.0.0.1:8960".to_string(),
            service_token: Some("sentinel-harness-secret".to_string()),
            stop_timeout_ms: 1_500,
            stop_grace_ms: 700,
            transport: HarnessTransport::Nats,
            message_timeout_ms: 60_000,
        };
        let debug = format!("{harness:?}");
        assert!(!debug.contains("sentinel-harness-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(debug.contains("http://127.0.0.1:8960"), "{debug}");
        assert!(debug.contains("1500"), "{debug}");
        assert!(debug.contains("700"), "{debug}");

        // unset stays visibly unset: the redaction hides the value, not
        // the configuration state
        let unset = format!("{:?}", HarnessApiConfig::default());
        assert!(unset.contains("service_token: None"), "{unset}");

        // the URLs that may carry credentials are masked the same way
        let db = DbConfig {
            url: "postgres://user:sentinel-db-secret@127.0.0.1:5432/launcher".to_string(),
        };
        let debug = format!("{db:?}");
        assert!(!debug.contains("sentinel-db-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let events = EventsConfig {
            nats_url: Some("nats://user:sentinel-nats-secret@127.0.0.1:4222".to_string()),
            ..EventsConfig::default()
        };
        let debug = format!("{events:?}");
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("nats://user:***@127.0.0.1:4222"), "{debug}");

        // the unset states stay visible
        assert!(
            format!("{:?}", DbConfig::default()).contains("url: \"\""),
            "{:?}",
            DbConfig::default()
        );
        assert!(
            format!("{:?}", EventsConfig::default()).contains("nats_url: None"),
            "{:?}",
            EventsConfig::default()
        );

        // the profile environment's values are masked, its keys and the
        // other fields stay readable
        let mut profile = HarnessProfile::default();
        profile.env.insert(
            "ANTHROPIC_API_KEY".to_string(),
            "sentinel-provider-secret".to_string(),
        );
        profile.extra_args = vec!["--model".to_string(), "sonnet".to_string()];
        let debug = format!("{profile:?}");
        assert!(!debug.contains("sentinel-provider-secret"), "{debug}");
        assert!(debug.contains("ANTHROPIC_API_KEY"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(debug.contains("sonnet"), "{debug}");

        // the parent config inherits the redaction through its own derive
        let mut config = LauncherConfig::default();
        config.sandbox.service_token = Some("sentinel-parent-secret".to_string());
        config.db.url = "postgres://user:sentinel-db-secret@127.0.0.1:5432/launcher".to_string();
        config.events.nats_url =
            Some("nats://user:sentinel-nats-secret@127.0.0.1:4222".to_string());
        config.profiles.insert("claude-code".to_string(), profile);
        let debug = format!("{config:?}");
        assert!(!debug.contains("sentinel-parent-secret"), "{debug}");
        assert!(!debug.contains("sentinel-db-secret"), "{debug}");
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(!debug.contains("sentinel-provider-secret"), "{debug}");
        assert!(debug.contains("ANTHROPIC_API_KEY"), "{debug}");
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair, maps onto the bus options with the service name, and never
    /// renders — the shared `BusConfig` path every daemon rides.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> SharedResult<()> {
        // defaults unchanged: no authentication
        let config = aioverload_shared::config::load_with_env::<LauncherConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "LAUNCHER_",
                overrides: &[],
            },
            std::iter::empty::<(&str, &str)>(),
        )?;
        assert_eq!(config.events.nats_user, None);
        assert_eq!(config.events.nats_password, None);
        assert_eq!(config.events.nats_credentials_file, None);

        // the env layer loads the pair; the options carry it, named
        let config = aioverload_shared::config::load_with_env::<LauncherConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "LAUNCHER_",
                overrides: &[],
            },
            [
                ("LAUNCHER_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("LAUNCHER_EVENTS__NATS_USER", "launcher"),
                ("LAUNCHER_EVENTS__NATS_PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        let options = config.events.bus_options("launcher-service")?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some("launcher-service"));
        assert_eq!(options.username.as_deref(), Some("launcher"));
        assert_eq!(options.password.as_deref(), Some("sentinel-nats-secret"));
        let debug = format!("{:?}", config.events);
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        // an incomplete pair is refused at config validation, before any
        // connection, without echoing the secret
        let config = aioverload_shared::config::load_with_env::<LauncherConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "LAUNCHER_",
                overrides: &[],
            },
            [
                ("LAUNCHER_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("LAUNCHER_EVENTS__NATS_USER", "launcher"),
            ],
        )?;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("without a password"), "{error}");
        let error = config.events.bus_options("launcher-service").unwrap_err();
        assert!(error.to_string().contains("without a password"), "{error}");
        Ok(())
    }
}
