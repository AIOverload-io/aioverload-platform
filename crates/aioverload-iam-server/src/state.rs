//! The IAM app state: layered config, the database pool, the signing keys,
//! the Cedar policy store, the audit publisher and the rate limiter.
//!
//! Everything the handlers, the guard and the boot sequence share lives here,
//! behind one `Arc`. The audit sink commits `audit_events` and the
//! `iam_outbox` row in one Postgres transaction (durable, fails closed with
//! the guard); the worker's outbox relay then publishes to `iam.v0.audit.*`
//! on JetStream at-least-once — so the trail survives a NATS outage and the
//! platform still gets its events.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aioverload_iam::audit::{AuditEvent, AuditPublisher, AuditSink, BoxFuture};
use aioverload_iam::authorizer::Authorizer;
use aioverload_iam::policy::PolicyStore;
use aioverload_iam::token::TokenAuthority;
use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::db::Store;

/// The service name audit events are attributed to.
pub const SERVICE_NAME: &str = "iam-service";

/// HTTP binding configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpConfig {
    /// The `host:port` the API binds to.
    #[serde(default = "default_bind")]
    pub bind: String,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            bind: default_bind(),
        }
    }
}

/// The default bind address.
fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}

/// Postgres connection configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbConfig {
    /// The connection URL, e.g. `postgres://user:pass@host:5432/iam`.
    #[serde(default = "default_db_url")]
    pub url: String,
}

impl Default for DbConfig {
    fn default() -> Self {
        DbConfig {
            url: default_db_url(),
        }
    }
}

/// The default database URL.
fn default_db_url() -> String {
    "postgres://postgres:postgres@127.0.0.1:5432/iam".to_string()
}

/// Token configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenConfig {
    /// How long an issued token lives, in seconds (minutes, not hours).
    #[serde(default = "default_token_ttl")]
    pub ttl_seconds: u64,
    /// Base64 (standard) 64-byte Ed25519 secret key — the expanded form
    /// pasetors expects (seed ‖ public key), as `TokenAuthority::to_config`
    /// emits — for a stable authority across restarts; a fresh ephemeral key
    /// is generated when unset (tokens die with the process).
    pub signing_key: Option<String>,
    /// Base64 32-byte public key matching `signing_key`.
    pub signing_public_key: Option<String>,
}

impl Default for TokenConfig {
    fn default() -> Self {
        TokenConfig {
            ttl_seconds: default_token_ttl(),
            signing_key: None,
            signing_public_key: None,
        }
    }
}

/// The default token ttl: fifteen minutes.
fn default_token_ttl() -> u64 {
    900
}

/// Cedar policy store configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// How often the store reloads its policies from the database, in
    /// seconds; role and policy changes take effect at most this late.
    #[serde(default = "default_reload_seconds")]
    pub reload_seconds: u64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            reload_seconds: default_reload_seconds(),
        }
    }
}

/// The default reload interval: thirty seconds.
fn default_reload_seconds() -> u64 {
    30
}

/// Token exchange configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeConfig {
    /// How many exchange attempts each origin IP may make per minute.
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_minute: u32,
}

impl Default for ExchangeConfig {
    fn default() -> Self {
        ExchangeConfig {
            rate_limit_per_minute: default_rate_limit(),
        }
    }
}

/// The default exchange rate limit.
fn default_rate_limit() -> u32 {
    20
}

/// NATS configuration; audit publishing and subscription are off when unset.
/// The optional static authentication of the service's bus identity
/// (`user`/`password`, or `credentials_file` — never both) rides the one
/// shared validation and redaction of `aioverload-events`.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct NatsConfig {
    /// The NATS server URL, e.g. `nats://127.0.0.1:4222`.
    pub url: Option<String>,
    /// The static user of the service's bus identity, set together with
    /// `password`.
    #[serde(default)]
    pub user: Option<String>,
    /// The static password of the service's bus identity. A secret — never
    /// committed, never logged, never rendered.
    #[serde(default)]
    pub password: Option<aioverload_events::bus::Secret>,
    /// Path to an nkeys credentials file (`.creds`) issued by IAM, the
    /// alternative to the user/password pair — never both.
    #[serde(default)]
    pub credentials_file: Option<std::path::PathBuf>,
}

/// A formatted config is a log line: the URL prints with its userinfo
/// redacted and the password never shows; the unset states stay visible.
impl std::fmt::Debug for NatsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsConfig")
            .field(
                "url",
                &self
                    .url
                    .as_deref()
                    .map(aioverload_events::bus::redact_userinfo),
            )
            .field("user", &self.user)
            .field("password", &self.password)
            .field("credentials_file", &self.credentials_file)
            .finish()
    }
}

impl NatsConfig {
    /// Validates the authentication combination — a complete user/password
    /// pair, a credentials file, or nothing; never half a pair, never both.
    ///
    /// # Errors
    ///
    /// Returns an error naming the problem, never the secret.
    pub fn validate(&self) -> SharedResult<()> {
        self.as_bus_config().validate()
    }

    /// The validated bus options for `service`: the configured URL, the
    /// client name and the static authentication, validated before any
    /// connection is dialed.
    ///
    /// # Errors
    ///
    /// Returns an error when no URL is configured, or when the credential
    /// combination is invalid; messages name the problem, never the secret.
    pub fn bus_options(&self, service: &str) -> SharedResult<aioverload_events::BusOptions> {
        self.as_bus_config().bus_options(service)
    }

    /// The section as the shared events config: the field names differ
    /// (`url` here, `nats_url` there), the credential rules are one.
    fn as_bus_config(&self) -> aioverload_events::bus::BusConfig {
        aioverload_events::bus::BusConfig {
            nats_url: self.url.clone(),
            nats_user: self.user.clone(),
            nats_password: self.password.clone(),
            nats_credentials_file: self.credentials_file.clone(),
        }
    }
}

/// Delegation configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationConfig {
    /// The longest a delegation may live, in seconds.
    #[serde(default = "default_max_delegation_ttl")]
    pub max_ttl_seconds: u64,
}

impl Default for DelegationConfig {
    fn default() -> Self {
        DelegationConfig {
            max_ttl_seconds: default_max_delegation_ttl(),
        }
    }
}

/// The default maximum delegation ttl: one hour.
fn default_max_delegation_ttl() -> u64 {
    3600
}

/// NATS credentials configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatsCredsConfig {
    /// How long minted NATS credentials live, in seconds.
    #[serde(default = "default_creds_ttl")]
    pub ttl_seconds: u64,
}

impl Default for NatsCredsConfig {
    fn default() -> Self {
        NatsCredsConfig {
            ttl_seconds: default_creds_ttl(),
        }
    }
}

/// The default NATS credentials ttl: twenty-four hours.
fn default_creds_ttl() -> u64 {
    86_400
}

/// A config secret: deserialized from the plain string, never rendered —
/// `Debug` prints `<redacted>`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedSeed(pub String);

impl std::fmt::Debug for RedactedSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Operator-mode deployment credentials (ADR-0021). When this section is
/// absent the server runs in legacy mode: the `/v0/deployment-credentials`
/// routes answer honestly that operator credentials are not configured, and
/// the legacy self-signed mint keeps its historical behavior. When present,
/// the legacy mint is retired and the deployment routes are live.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorConfig {
    /// The operator-mode NATS URL the account claims are pushed to.
    pub url: String,
    /// The platform account public key every deployment user belongs to.
    pub account_public_key: String,
    /// The account signing seed: signs the deployment user JWTs.
    pub account_signing_seed: RedactedSeed,
    /// The operator seed: signs the account JWT rebuilds, nothing else.
    pub operator_seed: RedactedSeed,
    /// The SYS account seed: mints the least-privilege push users.
    pub sys_account_seed: RedactedSeed,
    /// How long a deployment user JWT lives, in seconds.
    #[serde(default = "default_deployment_user_ttl")]
    pub user_ttl_seconds: u64,
    /// Account-push retries after the first attempt.
    #[serde(default = "default_push_retries")]
    pub push_retries: u32,
    /// Delay between account-push attempts, in milliseconds.
    #[serde(default = "default_push_retry_delay_ms")]
    pub push_retry_delay_ms: u64,
    /// How many renewal attempts each origin IP may make per minute.
    #[serde(default = "default_renew_rate_limit")]
    pub renew_rate_limit_per_minute: u32,
    /// The accepted clock skew of a renewal proof timestamp, in seconds.
    #[serde(default = "default_renew_max_skew")]
    pub renew_max_skew_seconds: i64,
}

/// The default deployment user JWT ttl: fifteen minutes (ADR-0019 §4).
fn default_deployment_user_ttl() -> u64 {
    900
}

/// The default account-push retry count.
fn default_push_retries() -> u32 {
    3
}

/// The default account-push retry delay: half a second.
fn default_push_retry_delay_ms() -> u64 {
    500
}

/// The default renewal rate limit.
fn default_renew_rate_limit() -> u32 {
    30
}

/// The default renewal proof clock skew: five minutes.
fn default_renew_max_skew() -> i64 {
    300
}

impl OperatorConfig {
    /// Builds the validated runtime custody and settings — at boot, never on
    /// the request path.
    ///
    /// # Errors
    ///
    /// Returns an error naming the invalid setting; never echoes a seed.
    pub fn build(&self) -> SharedResult<OperatorState> {
        let custody = aioverload_iam::operator::OperatorCustody::new(
            &self.account_public_key,
            &self.account_signing_seed.0,
            &self.operator_seed.0,
            &self.sys_account_seed.0,
        )?;
        if self.user_ttl_seconds == 0
            || chrono::Duration::from_std(Duration::from_secs(self.user_ttl_seconds)).is_err()
        {
            return Err(format!(
                "operator.user_ttl_seconds = {} is out of range; a deployment user JWT lives at least one second",
                self.user_ttl_seconds
            )
            .into());
        }
        if self.renew_max_skew_seconds < 0 {
            return Err("operator.renew_max_skew_seconds must not be negative".into());
        }
        Ok(OperatorState {
            url: self.url.clone(),
            custody,
            user_ttl: Duration::from_secs(self.user_ttl_seconds),
            push_retries: self.push_retries,
            push_retry_delay: Duration::from_millis(self.push_retry_delay_ms),
            renew_max_skew_seconds: self.renew_max_skew_seconds,
            renew_rate: RateLimiter::new(self.renew_rate_limit_per_minute.max(1)),
            push_lock: tokio::sync::Mutex::new(()),
        })
    }
}

/// The runtime operator state: the validated custody, the renewal limiter
/// and the push serialization.
pub struct OperatorState {
    /// The operator-mode NATS URL the account claims are pushed to.
    pub url: String,
    /// The validated key custody.
    pub custody: aioverload_iam::operator::OperatorCustody,
    /// How long a deployment user JWT lives.
    pub user_ttl: Duration,
    /// Account-push retries after the first attempt.
    pub push_retries: u32,
    /// Delay between account-push attempts.
    pub push_retry_delay: Duration,
    /// The accepted clock skew of a renewal proof timestamp, in seconds.
    pub renew_max_skew_seconds: i64,
    /// The renewal rate limiter.
    pub renew_rate: RateLimiter,
    /// Serializes the account-JWT rebuild+push so two concurrent revocations
    /// cannot lose one revocation between the database read and the push.
    pub push_lock: tokio::sync::Mutex<()>,
}

/// Command proof configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandProofConfig {
    /// The longest a command proof may live, in seconds. The replay window
    /// of a proof is its ttl, so it stays seconds (ADR-0016: at most sixty).
    #[serde(default = "default_command_proof_ttl")]
    pub max_ttl_seconds: u64,
}

impl Default for CommandProofConfig {
    fn default() -> Self {
        CommandProofConfig {
            max_ttl_seconds: default_command_proof_ttl(),
        }
    }
}

/// The default maximum command proof ttl: sixty seconds.
fn default_command_proof_ttl() -> u64 {
    60
}

/// The audit trail's retention floor, in days (ADR-0027 §7): even enabled,
/// the purge never touches rows younger than one year — the boot
/// validation refuses a lower `max_age_days`.
pub const AUDIT_RETENTION_FLOOR_DAYS: u32 = 365;

/// The audit trail retention of ADR-0027 §7: optional, off by default, and
/// decision-independent — the trail is a sink, never an input (no guard
/// decision, ownership resolution or delegation check reads
/// `audit_events`), so purging old rows never changes a decision.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRetentionConfig {
    /// The master switch — default keep-forever. With the default config
    /// no row is ever deleted, and the loop's first pass runs only after
    /// one full interval, so a boot never destroys data.
    #[serde(default)]
    pub enabled: bool,
    /// Purge only rows older than this, in days. The floor is
    /// [`AUDIT_RETENTION_FLOOR_DAYS`] even when enabled.
    #[serde(default = "default_audit_max_age_days")]
    pub max_age_days: u32,
    /// Rows per pass.
    #[serde(default = "default_audit_retention_batch_size")]
    pub batch_size: i64,
    /// How often the sweep runs, in seconds; `0` disables the loop
    /// entirely (the first pass included).
    #[serde(default = "default_audit_retention_interval_secs")]
    pub interval_secs: u64,
}

impl Default for AuditRetentionConfig {
    fn default() -> Self {
        AuditRetentionConfig {
            enabled: false,
            max_age_days: default_audit_max_age_days(),
            batch_size: default_audit_retention_batch_size(),
            interval_secs: default_audit_retention_interval_secs(),
        }
    }
}

/// The default audit retention floor: one year.
fn default_audit_max_age_days() -> u32 {
    AUDIT_RETENTION_FLOOR_DAYS
}

/// The default audit purge batch size.
fn default_audit_retention_batch_size() -> i64 {
    500
}

/// The default audit retention sweep interval: one hour.
fn default_audit_retention_interval_secs() -> u64 {
    3_600
}

/// Day-one bootstrap configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapConfig {
    /// The password of the `admin` human principal created when no org-admin
    /// exists yet. Change it in every real deployment.
    #[serde(default = "default_admin_password")]
    pub admin_password: String,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        BootstrapConfig {
            admin_password: default_admin_password(),
        }
    }
}

/// The default bootstrap admin password (documented, loudly warned).
fn default_admin_password() -> String {
    "admin-bootstrap-change-me".to_string()
}

/// The layered configuration of the IAM service: serde defaults <- file <-
/// `IAM_`-prefixed environment <- `--set` overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// HTTP binding.
    #[serde(default)]
    pub http: HttpConfig,
    /// Postgres connection.
    #[serde(default)]
    pub db: DbConfig,
    /// Tokens.
    #[serde(default)]
    pub token: TokenConfig,
    /// The Cedar policy store.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// The token exchange.
    #[serde(default)]
    pub exchange: ExchangeConfig,
    /// NATS (audit events), off when unset.
    #[serde(default)]
    pub nats: NatsConfig,
    /// Delegations.
    #[serde(default)]
    pub delegation: DelegationConfig,
    /// NATS credentials minting.
    #[serde(default)]
    pub nats_creds: NatsCredsConfig,
    /// Operator-mode deployment credentials (ADR-0021); absent = legacy mode.
    #[serde(default)]
    pub operator: Option<OperatorConfig>,
    /// Command proofs.
    #[serde(default)]
    pub command_proof: CommandProofConfig,
    /// The audit trail retention (ADR-0027 §7); off when unset.
    #[serde(default)]
    pub audit_retention: AuditRetentionConfig,
    /// Day-one bootstrap.
    #[serde(default)]
    pub bootstrap: BootstrapConfig,
}

impl Config {
    /// How long issued tokens live.
    #[must_use]
    pub fn token_ttl(&self) -> Duration {
        Duration::from_secs(self.token.ttl_seconds)
    }

    /// The longest a delegation may live.
    #[must_use]
    pub fn max_delegation_ttl(&self) -> Duration {
        Duration::from_secs(self.delegation.max_ttl_seconds)
    }

    /// How long minted NATS credentials live.
    #[must_use]
    pub fn nats_creds_ttl(&self) -> Duration {
        Duration::from_secs(self.nats_creds.ttl_seconds)
    }

    /// The longest a command proof may live.
    #[must_use]
    pub fn command_proof_max_ttl(&self) -> Duration {
        Duration::from_secs(self.command_proof.max_ttl_seconds)
    }

    /// Validates the configuration at boot — fail fast instead of
    /// discovering a broken value on the request path.
    ///
    /// The maximum delegation ttl must convert into the chrono duration the
    /// delegation expiry arithmetic uses; an out-of-range value would
    /// otherwise surface per request.
    ///
    /// # Errors
    ///
    /// Returns an error naming the invalid setting.
    pub fn validate(&self) -> SharedResult<()> {
        // the bus identity's credential combination is a boot-time rule:
        // a half pair or an ambiguous one never reaches the dial
        self.nats.validate()?;
        if chrono::Duration::from_std(self.max_delegation_ttl()).is_err() {
            return Err(format!(
                "delegation.max_ttl_seconds = {} is out of range; the delegation expiry arithmetic cannot represent it",
                self.delegation.max_ttl_seconds
            )
            .into());
        }
        if chrono::Duration::from_std(self.command_proof_max_ttl()).is_err() {
            return Err(format!(
                "command_proof.max_ttl_seconds = {} is out of range; the proof expiry arithmetic cannot represent it",
                self.command_proof.max_ttl_seconds
            )
            .into());
        }
        // ADR-0016: a proof's replay window is its ttl, so the configured
        // maximum itself must stay within 1..=60 seconds.
        if !(1..=60).contains(&self.command_proof.max_ttl_seconds) {
            return Err(format!(
                "command_proof.max_ttl_seconds = {} is out of range; a command proof lives between 1 and 60 seconds (ADR-0016)",
                self.command_proof.max_ttl_seconds
            )
            .into());
        }
        // ADR-0027 §7: the audit retention floor holds even when the purge
        // is enabled — one year, never less.
        if self.audit_retention.max_age_days < AUDIT_RETENTION_FLOOR_DAYS {
            return Err(format!(
                "audit_retention.max_age_days = {} is below the floor: the audit trail keeps at least {} days (ADR-0027 §7)",
                self.audit_retention.max_age_days, AUDIT_RETENTION_FLOOR_DAYS
            )
            .into());
        }
        if self.audit_retention.batch_size <= 0 {
            return Err("audit_retention.batch_size must be positive".into());
        }
        // The operator section must build: a broken custody fails the boot,
        // never a request.
        if let Some(operator) = &self.operator {
            operator.build()?;
        }
        Ok(())
    }
}

/// The audit sink of the IAM service: persists the durable trail AND its
/// `iam_outbox` row in one Postgres transaction (ADR-0039 §4). The worker's
/// outbox relay publishes committed rows to JetStream at-least-once under
/// the deterministic `decision_id`.
#[derive(Clone)]
pub struct ServerAudit {
    store: Store,
    publisher: Option<AuditPublisher>,
}

impl ServerAudit {
    /// A sink persisting into the store, enqueueing bus publication in the
    /// same transaction when a bus publisher is configured.
    #[must_use]
    pub fn new(store: Store, publisher: Option<AuditPublisher>) -> Self {
        ServerAudit { store, publisher }
    }

    /// The optional bus publisher, for the host's subscriber wiring.
    #[must_use]
    pub fn publisher(&self) -> Option<&AuditPublisher> {
        self.publisher.as_ref()
    }
}

impl AuditSink for ServerAudit {
    fn audit<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            let outbox = match &self.publisher {
                Some(publisher) => Some(aioverload_events::outbox::OutboxEvent::new(
                    Some(event.decision_id),
                    event.kind.subject()?,
                    publisher.source(),
                    event,
                )?),
                None => None,
            };
            // The durable trail and its outbox row commit together: a
            // failure here fails the guard closed.
            self.store
                .insert_audit_with_outbox(event, outbox.as_ref())
                .await
        })
    }
}

/// A fixed-window per-origin rate limiter for the token exchange.
#[derive(Debug)]
pub struct RateLimiter {
    per_minute: u32,
    state: std::sync::Mutex<std::collections::HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    /// A limiter allowing `per_minute` attempts per origin per minute.
    #[must_use]
    pub fn new(per_minute: u32) -> Self {
        RateLimiter {
            per_minute,
            state: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Whether one more attempt from the origin is allowed right now.
    ///
    /// A poisoned lock denies: fail closed.
    #[must_use]
    pub fn allow(&self, origin: IpAddr) -> bool {
        const WINDOW: Duration = Duration::from_secs(60);
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let now = Instant::now();
        let allowed = match state.get(&origin) {
            Some((window_start, count)) => {
                now.duration_since(*window_start) >= WINDOW || *count < self.per_minute
            }
            None => true,
        };
        if allowed {
            let entry = state.entry(origin).or_insert((now, 0));
            if now.duration_since(entry.0) >= WINDOW {
                entry.0 = now;
                entry.1 = 0;
            }
            entry.1 += 1;
        }
        allowed
    }
}

/// The shared axum state: the pool, the signing keys, the Cedar policy store,
/// the audit sink and the service configuration.
pub struct AppState {
    /// The config this service was booted with.
    pub config: Config,
    /// The SQL-first store.
    pub store: Store,
    /// The token authority (Ed25519 keypair).
    pub tokens: Arc<TokenAuthority>,
    /// The hot-reloadable Cedar policy store.
    pub policies: Arc<PolicyStore>,
    /// The authorizer over the policy store.
    pub authorizer: Arc<Authorizer>,
    /// The fan-out audit sink.
    pub audit: Arc<ServerAudit>,
    /// The API key and password hasher.
    pub hasher: aioverload_iam::apikey::KeyHasher,
    /// The exchange rate limiter.
    pub rate: RateLimiter,
    /// The operator-mode deployment credentials state; `None` = legacy mode.
    pub operator: Option<Arc<OperatorState>>,
}

impl AppState {
    /// Builds the state from its wired parts.
    #[must_use]
    pub fn new(
        config: Config,
        pool: PgPool,
        tokens: Arc<TokenAuthority>,
        policies: Arc<PolicyStore>,
        audit: Arc<ServerAudit>,
        operator: Option<Arc<OperatorState>>,
    ) -> Self {
        let authorizer = Arc::new(Authorizer::new(policies.clone()));
        let rate = RateLimiter::new(config.exchange.rate_limit_per_minute.max(1));
        AppState {
            config,
            store: Store::new(pool),
            tokens,
            policies,
            authorizer,
            audit,
            hasher: aioverload_iam::apikey::KeyHasher::new(),
            rate,
            operator,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_are_sane() {
        let config = Config::default();
        assert_eq!(config.http.bind, "127.0.0.1:8080");
        assert_eq!(config.token.ttl_seconds, 900);
        assert_eq!(config.policy.reload_seconds, 30);
        assert_eq!(config.exchange.rate_limit_per_minute, 20);
        assert!(config.nats.url.is_none());
        assert_eq!(config.delegation.max_ttl_seconds, 3600);
        assert_eq!(config.nats_creds.ttl_seconds, 86_400);
        assert_eq!(config.command_proof.max_ttl_seconds, 60);
        assert_eq!(config.bootstrap.admin_password, "admin-bootstrap-change-me");
        assert_eq!(config.token_ttl(), Duration::from_secs(900));
    }

    #[test]
    fn the_delegation_ttl_validates_at_boot_not_on_the_request_path() {
        // The default is representable.
        assert!(Config::default().validate().is_ok());

        // An out-of-range maximum cannot become a delegation expiry; the
        // boot fails fast and names the setting.
        let mut config = Config::default();
        config.delegation.max_ttl_seconds = u64::MAX;
        let error = config
            .validate()
            .expect_err("an out-of-range delegation ttl must fail the boot");
        assert!(
            error.to_string().contains("delegation.max_ttl_seconds"),
            "the error names the setting: {error}"
        );
    }

    #[test]
    fn the_command_proof_ttl_validates_at_boot() {
        // 1..=60 seconds are valid (ADR-0016: the replay window is the ttl).
        for ttl in [1, 30, 60] {
            let mut config = Config::default();
            config.command_proof.max_ttl_seconds = ttl;
            assert!(config.validate().is_ok(), "a ttl of {ttl}s is valid");
        }

        // Zero and anything above sixty fail the boot, naming the setting.
        for ttl in [0, 61, u64::MAX] {
            let mut config = Config::default();
            config.command_proof.max_ttl_seconds = ttl;
            let error = config
                .validate()
                .expect_err("an out-of-range command proof ttl must fail the boot");
            assert!(
                error.to_string().contains("command_proof.max_ttl_seconds"),
                "the error names the setting: {error}"
            );
        }
    }

    #[test]
    fn config_loads_from_layers() -> SharedResult<()> {
        let config: Config = aioverload_shared::config::load_with_env(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "IAM_",
                overrides: &[
                    ("http.bind".to_string(), "0.0.0.0:9999".to_string()),
                    ("token.ttl_seconds".to_string(), "300".to_string()),
                ],
            },
            [("IAM_DB__URL", "postgres://env:env@host:5432/iam")],
        )?;
        assert_eq!(config.http.bind, "0.0.0.0:9999");
        assert_eq!(config.token.ttl_seconds, 300);
        assert_eq!(config.db.url, "postgres://env:env@host:5432/iam");
        // sections no layer touched keep their documented defaults — the
        // partially overridden [token] keeps its optional keys unset
        assert_eq!(config.token.signing_key, None);
        assert_eq!(config.policy.reload_seconds, 30);
        assert_eq!(config.exchange.rate_limit_per_minute, 20);
        assert_eq!(config.delegation.max_ttl_seconds, 3600);
        assert_eq!(config.command_proof.max_ttl_seconds, 60);
        assert_eq!(config.bootstrap.admin_password, "admin-bootstrap-change-me");
        Ok(())
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair, maps onto the shared bus options and never renders.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> SharedResult<()> {
        // defaults unchanged: the section is off, no authentication
        let config = Config::default();
        assert!(config.nats.url.is_none());
        assert!(config.nats.user.is_none());
        assert!(config.nats.password.is_none());
        assert!(config.nats.credentials_file.is_none());
        config.validate()?;

        // the env layer loads the pair; the options carry it, named
        let config: Config = aioverload_shared::config::load_with_env(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "IAM_",
                overrides: &[],
            },
            [
                ("IAM_NATS__URL", "nats://127.0.0.1:4222"),
                ("IAM_NATS__USER", "iam"),
                ("IAM_NATS__PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        config.validate()?;
        let options = config.nats.bus_options(SERVICE_NAME)?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some(SERVICE_NAME));
        assert_eq!(options.username.as_deref(), Some("iam"));
        assert_eq!(options.password.as_deref(), Some("sentinel-nats-secret"));
        let debug = format!("{:?}", config.nats);
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        // the URL's userinfo redacts in Debug the same way
        let with_userinfo = NatsConfig {
            url: Some("nats://iam:url-s3cret@127.0.0.1:4222".to_string()),
            ..NatsConfig::default()
        };
        let debug = format!("{with_userinfo:?}");
        assert!(!debug.contains("url-s3cret"), "{debug}");
        assert!(debug.contains("nats://iam:***@127.0.0.1:4222"), "{debug}");

        // an incomplete pair fails the boot validation, before any
        // connection, without echoing the secret
        let config: Config = aioverload_shared::config::load_with_env(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "IAM_",
                overrides: &[],
            },
            [
                ("IAM_NATS__URL", "nats://127.0.0.1:4222"),
                ("IAM_NATS__PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("without a username"), "{error}");
        assert!(!error.contains("sentinel-nats-secret"), "{error}");
        Ok(())
    }

    #[test]
    fn rate_limiter_allows_up_to_the_limit_per_window() {
        let limiter = RateLimiter::new(3);
        let origin: IpAddr = "10.0.0.1".parse().expect("a valid ip");
        assert!(limiter.allow(origin));
        assert!(limiter.allow(origin));
        assert!(limiter.allow(origin));
        assert!(
            !limiter.allow(origin),
            "the fourth attempt in the window must be denied"
        );
        // A different origin has its own window.
        let other: IpAddr = "10.0.0.2".parse().expect("a valid ip");
        assert!(limiter.allow(other));
    }

    #[test]
    fn rate_limiter_resets_after_the_window() {
        let limiter = RateLimiter::new(1);
        let origin: IpAddr = "10.0.0.3".parse().expect("a valid ip");
        assert!(limiter.allow(origin));
        assert!(!limiter.allow(origin));
        // Force the window to have elapsed by rewinding its start.
        {
            let mut state = limiter.state.lock().expect("the limiter lock");
            let entry = state.get_mut(&origin).expect("the origin's window");
            entry.0 = Instant::now() - Duration::from_secs(61);
        }
        assert!(limiter.allow(origin), "a new window resets the count");
    }
}
