//! The launch pipeline: the whole story of one launch — authorize (the
//! guard, before any handler logic), mint the delegated agent token and
//! its NATS credentials, create and provision the sandbox environment,
//! spawn the harness (ours via its session API, external via its adapter),
//! emit `agent.v0.launched`, stream the output, record artifacts, destroy
//! the environment on exit, emit `run.v0.completed`.
//!
//! # The credential chain, and whose token drives which call
//!
//! - the **caller's token** creates the environment and provisions it: the
//!   caller owns what it launches, and the sandbox sees the creator as the
//!   owner;
//! - the **delegated agent token** (minted per run, strictly smaller subset
//!   of the caller's scopes) spawns and drives the harness: the agent acts
//!   on behalf of the caller, which is exactly the delegation iam minted —
//!   it is also the credential the harness itself uses from inside the
//!   environment once it runs;
//! - the **launcher's service token** (optional config) tears environments
//!   down when no run credential reaches that far: teardown after the
//!   turn, the graceful session stop of a stopped run, and the boot
//!   reconciler's cleanup of orphaned environments. The sandbox's env
//!   routes and the harness's session routes are owner-gated (ADR-0012),
//!   so the practical choice is an org-admin service identity.
//!
//! # Resumable state
//!
//! Every phase transition persists as it happens ([`Store::mark_minted`],
//! [`Store::mark_spawned`], [`Store::begin_stop`], [`Store::finish`]), so
//! the store is the source of truth a crashed launcher resumes from:
//! [`Launcher::reconcile`] closes every run left non-terminal — the
//! harness process died with the launcher's exec stream — destroying the
//! environment left behind, and sweeps the terminal runs whose environment
//! destroy never confirmed, so a failed destroy leaks nothing and a
//! confirmed one is never destroyed twice. True reattachment to a
//! still-running harness needs a sandbox exec-session API (a named
//! follow-up); the reconciler's honest close-out is what round 1 ships.
//!
//! # Exactly one destroy, exactly one terminal event
//!
//! The environment dies exactly once, and `run.v0.completed` publishes
//! exactly once, however the stop/finalize/launch races interleave — the
//! guards ride the SQL itself, so the decision is atomic across replicas:
//!
//! - the terminal transition is first-writer-wins ([`Store::finish`]);
//!   from `stopping` only the claiming stop's `stopped` may land, so a
//!   monitor's racing finalize is refused and does none of the cleanup;
//! - a stop claims the run through [`Store::begin_stop`] before any
//!   cleanup: the graceful session stop (ours) and the environment
//!   destroy belong to that one stop;
//! - a launch whose [`Store::mark_spawned`] is refused (a stop claimed
//!   the run mid-launch, before the environment id was recorded) destroys
//!   the environment it created itself — the stop saw none to destroy;
//! - a destroy that fails leaves the run's `env_destroyed` marker unset,
//!   and the boot reconciler's sweep retries it.
//!
//! # Idempotent commands (ADR-0016)
//!
//! `run.create` and `run.stop` are durable commands, journaled in
//! `run_commands` whatever the face (HTTP today, NATS next): the first
//! writer wins the claim, a redelivery replays the stored result, and a
//! crashed executor is reconciled against the run row — never silently
//! re-run when re-running could double the effect. A create binds the
//! caller-generated run id to the owner, harness, profile and prompt
//! (same content replays, different content conflicts, and no second
//! delegation, environment or session); a stop is idempotent by run id,
//! so a crashed stop simply re-executes.
//!
//! # The iam client half
//!
//! [`IamClient`] is the launcher's thin HTTP client over the two iam routes
//! the pipeline needs — `POST /v0/delegations` (the caller's token) and
//! `POST /v0/nats-credentials` (the *agent's own* token: the mint route's
//! contract is self-or-org-admin, so the agent minting its own credentials
//! is exactly the privilege the delegation designed). The guard reads
//! principals and delegations through its own sources ([`crate::guard`]);
//! this client is pipeline-only.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle;
use aioverload_sandbox::SandboxClient;
use aioverload_sandbox::exec::ExecEvent;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use crate::artifacts::Artifacts;
use crate::config::LauncherConfig;
use crate::harnesses::ours::{HarnessApiClient, SessionStop};
use crate::harnesses::{self, HarnessKind, LaunchInputs};
use crate::state::{BeginCommand, RunEvent, RunRecord, RunStatus, SequencedEvent, Store};

/// The service name lifecycle events are attributed to.
pub const SERVICE: &str = "launcher-service";

/// The launch request: which harness, with what task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchRequest {
    /// The harness catalog id, e.g. `claude-code` or `ours`.
    pub harness: String,
    /// The task the harness runs.
    pub prompt: String,
    /// The launch profile to use; defaults to the harness id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The caller-generated run id for idempotent get-or-create
    /// (ADR-0016): the same id with the same content replays the run —
    /// no second delegation, environment or session — and different
    /// content is a conflict. Absent, the launch is a plain creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<Uuid>,
    /// The AgentDeployment to compose (ADR-0017, ADR-0019): when present,
    /// the launch composes the deployment — the environment with its bridge
    /// sidecar, the per-deployment identity, and for D2 the harness session
    /// created with the deployment credential. Absent, a plain launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<crate::deployment::DeploymentSpec>,
    /// The Job the run belongs to (ADR-0017): the workflow references of an
    /// agent step. All three of `job_id`, `workflow_execution_id` and
    /// `step_execution_id` are required together; absent, an ordinary
    /// launch. Coordinates only — the launcher holds no orchestration logic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<Uuid>,
    /// The workflow execution the run belongs to (ADR-0017); required
    /// together with `job_id` and `step_execution_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_execution_id: Option<Uuid>,
    /// The agent step's execution id (ADR-0017); required together with
    /// `job_id` and `workflow_execution_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_execution_id: Option<Uuid>,
}

impl LaunchRequest {
    /// The workflow coordinates, when the launch is an agent step's run:
    /// all three or none (ADR-0017). The ids are validated UUIDs by type.
    ///
    /// # Errors
    ///
    /// Returns an error when only some of the three are present.
    pub fn workflow_coordinates(&self) -> Result<Option<(Uuid, Uuid, Uuid)>, String> {
        match (
            self.job_id,
            self.workflow_execution_id,
            self.step_execution_id,
        ) {
            (None, None, None) => Ok(None),
            (Some(job_id), Some(workflow_execution_id), Some(step_execution_id)) => {
                Ok(Some((job_id, workflow_execution_id, step_execution_id)))
            }
            _ => Err(
                "job_id, workflow_execution_id and step_execution_id are required together"
                    .to_string(),
            ),
        }
    }
}

/// How long a crashed create blocks its run id before a redelivery
/// reconciles it — past any legitimate launch (the delegated token's own
/// ttl bounds the pipeline).
const CREATE_LEASE: Duration = Duration::from_secs(3_600);
/// How long a crashed stop blocks its command id before a redelivery
/// reconciles it.
const STOP_LEASE: Duration = Duration::from_secs(900);
/// How many times a journaled command re-reads after losing a takeover
/// race before giving up honestly.
const BEGIN_ATTEMPTS: usize = 4;

/// The idempotent outcome of a run command: executed by this call, or
/// replayed from the journal. Faces use it to stay honest — a replayed
/// create is a `200`, not a `201`, and publishes no duplicate lifecycle
/// events.
#[derive(Debug, Clone, PartialEq)]
pub enum OpOutcome<T> {
    /// This call performed the effect.
    Executed(T),
    /// The effect happened before (or elsewhere); this is the stored
    /// result.
    Replayed(T),
}

impl<T> OpOutcome<T> {
    /// The value, whichever way it arrived.
    #[must_use]
    pub fn into_inner(self) -> T {
        match self {
            OpOutcome::Executed(value) | OpOutcome::Replayed(value) => value,
        }
    }

    /// Whether this call performed the effect.
    #[must_use]
    pub fn was_executed(&self) -> bool {
        matches!(self, OpOutcome::Executed(_))
    }
}

/// The command error, shaped for both faces: the HTTP layer maps it to a
/// status code, the command face will map it to a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandError {
    /// No run with this id exists (`404`).
    NotFound(String),
    /// The id exists with different content (`409`).
    Conflict(String),
    /// Another instance is executing this id right now (`409`, retryable
    /// by redelivery).
    InProgress(String),
    /// The command failed; terminal failures replay this same error
    /// (`500`).
    Failed(String),
    /// The request is malformed (`400`).
    Invalid(String),
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandError::NotFound(message)
            | CommandError::Conflict(message)
            | CommandError::InProgress(message)
            | CommandError::Failed(message)
            | CommandError::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CommandError {}

/// Maps a store failure to the internal error it is.
fn internal(error: impl std::fmt::Display) -> CommandError {
    CommandError::Failed(format!("the idempotence store failed: {error}"))
}

/// The sha256 hex of some canonical bytes.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// The canonical hash of a create: the same run id with a different owner,
/// harness, profile, prompt, deployment spec or workflow coordinates is a
/// conflict, and this is what proves it. Public for reconciliation tooling
/// (and the tests that seed crashed creators).
#[must_use]
pub fn create_request_hash(run_id: Uuid, owner_id: Uuid, request: &LaunchRequest) -> String {
    let canonical = serde_json::json!({
        "kind": "create",
        "run_id": run_id,
        "owner_id": owner_id,
        "harness": request.harness,
        "profile": request.profile.clone().unwrap_or_else(|| request.harness.clone()),
        "prompt": request.prompt,
        "deployment": request.deployment,
        "job_id": request.job_id,
        "workflow_execution_id": request.workflow_execution_id,
        "step_execution_id": request.step_execution_id,
    });
    sha256_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// The canonical hash of a stop: the command id binds the run it stops.
/// Public for reconciliation tooling (and the tests that seed crashed
/// stoppers).
#[must_use]
pub fn stop_request_hash(run_id: Uuid) -> String {
    let canonical = serde_json::json!({ "kind": "stop", "run_id": run_id });
    sha256_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// The delegated agent token and its record, minted by iam — the wire shape
/// of iam's `POST /v0/delegations` response, mirrored field for field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delegation {
    /// The agent principal.
    pub agent_id: Uuid,
    /// The delegation record.
    pub delegation_id: Uuid,
    /// The agent's short-lived token, carrying the on-behalf-of chain.
    pub token: String,
    /// When the delegation expires.
    pub expires_at: DateTime<Utc>,
    /// The delegated scopes.
    pub scopes: Vec<String>,
}

/// The launcher's iam client: delegation minting and the per-deployment
/// credential lifecycle (ADR-0021).
#[derive(Debug, Clone)]
pub struct IamClient {
    base: reqwest::Url,
    http: reqwest::Client,
}

impl IamClient {
    /// A client for the iam API at `base_url`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(base_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(base_url)
            .map_err(|e| format!("the configured iam URL `{base_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{base_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamClient { base, http })
    }

    fn url(&self, segments: &[&str]) -> SharedResult<reqwest::Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(segments.iter().copied());
        Ok(url)
    }

    /// Mints a delegated agent token with the caller's own token — the
    /// scopes must be a strictly smaller subset of the caller's.
    ///
    /// # Errors
    ///
    /// Returns an error when iam is unreachable, refuses the delegation or
    /// answers a malformed body.
    pub async fn create_delegation(
        &self,
        caller_token: &str,
        agent_name: &str,
        scopes: &[String],
        ttl_seconds: u64,
    ) -> SharedResult<Delegation> {
        let url = self.url(&["v0", "delegations"])?;
        let response = self
            .http
            .post(url)
            .bearer_auth(caller_token)
            .json(&serde_json::json!({
                "agent_name": agent_name,
                "scopes": scopes,
                "ttl_seconds": ttl_seconds,
            }))
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        Self::parse(response, "the delegation").await
    }

    /// Provisions the deployment's NATS credential (ADR-0021): one binding
    /// per launcher-generated deployment id, first-writer-wins. The owner is
    /// derived by iam, never asserted: D1 binds the caller (the verified
    /// owner), D2 derives owner and agent from the `delegation_id` alone —
    /// and iam creates the agent's API key itself, so no org-admin call
    /// happens anywhere. The returned secrets are shown exactly once: they
    /// are injected into the bridge spec and never persisted.
    ///
    /// # Errors
    ///
    /// Returns an error when iam is unreachable, refuses the provision (a
    /// foreign or revoked delegation, a duplicate deployment id) or answers
    /// a malformed body.
    pub async fn provision_deployment_credential(
        &self,
        caller_token: &str,
        deployment_id: Uuid,
        shape: &str,
        delegation_id: Option<Uuid>,
        session_id: Option<Uuid>,
    ) -> SharedResult<DeploymentCredential> {
        let url = self.url(&["v0", "deployment-credentials"])?;
        let response = self
            .http
            .post(url)
            .bearer_auth(caller_token)
            .json(&serde_json::json!({
                "deployment_id": deployment_id,
                "shape": shape,
                "delegation_id": delegation_id,
                "session_id": session_id,
            }))
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        Self::parse(response, "the deployment credential").await
    }

    /// Revokes the deployment's credential (and, for D2, its delegation):
    /// the guard-level cut plus the transport push. Idempotent and
    /// repairing — a 502 means revoked in IAM but the transport push failed,
    /// and calling again retries the push.
    ///
    /// # Errors
    ///
    /// Returns an error when iam is unreachable or answers anything but
    /// 204/502 — the caller decides whether a retry repairs.
    pub async fn revoke_deployment_credential(
        &self,
        caller_token: &str,
        deployment_id: Uuid,
    ) -> SharedResult<()> {
        let url = self.url(&[
            "v0",
            "deployment-credentials",
            &deployment_id.to_string(),
            "revoke",
        ])?;
        let response = self
            .http
            .post(url)
            .bearer_auth(caller_token)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body = response.text().await.unwrap_or_default();
        Err(format!("iam refused the deployment credential revocation: {status} {body}").into())
    }

    /// Exchanges an API key for a token, naming the delegation the agent
    /// acts through (the chained exchange, ADR-0019 §5): the issued token
    /// carries `on_behalf_of` and the delegation's fresh scopes. The token
    /// is held in memory only — the launcher never persists it.
    ///
    /// # Errors
    ///
    /// Returns an error when iam is unreachable, refuses the exchange or
    /// answers a malformed body.
    pub async fn exchange_api_key(
        &self,
        api_key: &str,
        delegation_id: Uuid,
    ) -> SharedResult<ExchangedToken> {
        let url = self.url(&["v0", "tokens", "exchange"])?;
        let response = self
            .http
            .post(url)
            .json(&serde_json::json!({
                "api_key": api_key,
                "delegation_id": delegation_id,
            }))
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        Self::parse(response, "the token exchange").await
    }

    /// One iam answer, checked and parsed.
    async fn parse<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
        what: &str,
    ) -> SharedResult<T> {
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| format!("reading iam's answer failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("iam refused {what}: {status} {body}").into());
        }
        serde_json::from_str(&body)
            .map_err(|e| format!("iam answered malformed data for {what}: {e}").into())
    }
}

/// A provisioned deployment credential as iam's
/// `POST /v0/deployment-credentials` returns it (ADR-0021) — the JWT, the
/// seed and the D2 API key are shown exactly once, held in memory only,
/// never persisted.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeploymentCredential {
    /// The bound deployment id.
    pub deployment_id: Uuid,
    /// The stable user nkey public key (the JWT subject across renewals).
    pub user_public_key: String,
    /// The account-signed user JWT.
    pub jwt: String,
    /// The user nkey seed — injected into the bridge container only.
    pub seed: String,
    /// When the user JWT expires.
    pub expires_at: DateTime<Utc>,
    /// D2 only: the agent's API key, created by iam itself — no org-admin
    /// call happens anywhere.
    #[serde(default)]
    pub api_key: Option<String>,
}

impl std::fmt::Debug for DeploymentCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentCredential")
            .field("deployment_id", &self.deployment_id)
            .field("user_public_key", &self.user_public_key)
            .field("jwt", &"***")
            .field("seed", &"***")
            .field("expires_at", &self.expires_at)
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .finish()
    }
}

/// A token from the chained exchange — held in memory only.
#[derive(Clone, Serialize, Deserialize)]
pub struct ExchangedToken {
    /// The opaque PASETO token.
    pub token: String,
    /// When the token expires.
    pub expires_at: DateTime<Utc>,
    /// The principal the token speaks for.
    pub principal_id: Uuid,
    /// The principal kind.
    pub kind: String,
    /// The scopes the token grants.
    pub scopes: Vec<String>,
}

impl std::fmt::Debug for ExchangedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangedToken")
            .field("token", &"***")
            .field("expires_at", &self.expires_at)
            .field("principal_id", &self.principal_id)
            .field("kind", &self.kind)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// The lifecycle publisher: `agent.v0.launched` and `run.v0.completed` on
/// the backbone, best effort — the run is the source of truth, the events
/// its broadcast (a NATS hiccup is warned, never fails a run).
#[derive(Clone)]
pub struct LauncherEvents {
    bus: Option<EventBus>,
}

impl LauncherEvents {
    /// A publisher connected to the backbone.
    #[must_use]
    pub fn connected(bus: EventBus) -> Self {
        LauncherEvents { bus: Some(bus) }
    }

    /// A publisher without a backbone (unit tests).
    #[must_use]
    pub fn disabled() -> Self {
        LauncherEvents { bus: None }
    }

    /// The bus the lifecycle events ride, when connected — the sandbox's
    /// command leg shares it.
    #[must_use]
    pub fn bus(&self) -> Option<EventBus> {
        self.bus.clone()
    }

    /// Publishes `agent.v0.launched`.
    pub async fn launched(&self, run: &RunRecord) {
        let payload = lifecycle::AgentLaunched {
            agent_id: run.agent_id.unwrap_or_else(Uuid::now_v7),
            env_id: run.env_id,
            harness: run.harness.clone(),
            launched_by: run.owner_id,
            metadata: crate::state::run_metadata(run),
        };
        self.publish(&lifecycle::AGENT_LAUNCHED, payload).await;
    }

    /// Publishes `run.v0.completed`.
    pub async fn completed(&self, run: &RunRecord, duration_ms: Option<u64>) {
        let payload = lifecycle::RunCompleted {
            run_id: run.id,
            session_id: run.session_id,
            agent_id: run.agent_id,
            outcome: match run.status {
                RunStatus::Succeeded => lifecycle::RunOutcome::Succeeded,
                _ => lifecycle::RunOutcome::Failed,
            },
            exit_code: run.exit_code,
            duration_ms,
            metadata: crate::state::run_metadata(run),
        };
        self.publish(&lifecycle::RUN_COMPLETED, payload).await;
    }

    /// One payload on one lifecycle subject, best effort.
    async fn publish<T: Serialize>(&self, spec: &lifecycle::LifecycleEventSpec, payload: T) {
        let Some(bus) = &self.bus else {
            return;
        };
        let Ok(subject) = spec.subject() else {
            return;
        };
        let envelope = EventEnvelope::new(SERVICE, payload);
        if let Err(e) = bus.publish(&subject, &envelope).await {
            tracing::warn!(
                error = %e,
                subject = spec.subject,
                "failed to publish a lifecycle event (the run is the source of truth)"
            );
        }
    }
}

/// The live tail of running runs: one broadcast channel per active run, so
/// `GET /v0/agents/{id}/output` streams as events arrive instead of
/// polling the store. Closed when the run finalizes.
#[derive(Debug, Default)]
pub struct LiveRuns {
    inner: std::sync::Mutex<HashMap<Uuid, tokio::sync::broadcast::Sender<SequencedEvent>>>,
}

impl LiveRuns {
    /// Joins the live channel of one run, when it is live.
    #[must_use]
    pub fn subscribe(
        &self,
        run_id: Uuid,
    ) -> Option<tokio::sync::broadcast::Receiver<SequencedEvent>> {
        self.inner
            .lock()
            .ok()?
            .get(&run_id)
            .map(tokio::sync::broadcast::Sender::subscribe)
    }

    /// Broadcasts one event to the run's live subscribers, if any.
    pub fn publish(&self, run_id: Uuid, event: &SequencedEvent) {
        if let Ok(inner) = self.inner.lock()
            && let Some(sender) = inner.get(&run_id)
        {
            let _ = sender.send(event.clone());
        }
    }

    /// Opens the live channel of one run.
    pub fn open(&self, run_id: Uuid) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let (sender, _) = tokio::sync::broadcast::channel(256);
        inner.insert(run_id, sender);
    }

    /// Closes the live channel; the subscribers' streams end.
    pub fn close(&self, run_id: Uuid) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.remove(&run_id);
        }
    }
}

/// The launcher: the pipeline over the store, iam, sandbox, the harness
/// registry, the backbone and the artifact sink.
#[derive(Clone)]
pub struct Launcher {
    /// The run-state store.
    pub store: Store,
    /// The iam client: delegation minting, NATS credentials.
    pub iam: IamClient,
    /// The sandbox daemon base URL.
    pub sandbox_url: String,
    /// The ours-harness session API base URL.
    pub harness_api_url: String,
    /// The harness registry as data.
    pub registry: crate::config::HarnessRegistry,
    /// The launch profiles.
    pub profiles: BTreeMap<String, crate::config::HarnessProfile>,
    /// The full configuration.
    pub config: Arc<LauncherConfig>,
    /// The lifecycle publisher.
    pub events: LauncherEvents,
    /// The artifact sink, when configured.
    pub artifacts: Option<Artifacts>,
    /// The live output channels.
    pub live: Arc<LiveRuns>,
}

/// The launcher→harness leg: the harness's durable NATS command face (the
/// default, ADR-0013) or the documented HTTP alternative for synchronous
/// calls. On the NATS face the harness's sandbox tools carry no caller
/// bearer, so they answer their honest no-credential error until the
/// per-deployment credential lands — the limitation stays named, not
/// routed around.
#[derive(Clone)]
enum HarnessLeg {
    /// The harness's durable command face over the bus.
    Nats {
        /// The bus the commands ride.
        bus: EventBus,
        /// The iam API base URL (the proof minter).
        iam_base: String,
        /// The `message` command's bound (it awaits the whole turn).
        timeout: Duration,
    },
    /// The documented HTTP alternative.
    Http {
        /// The harness daemon base URL.
        url: String,
    },
}

impl HarnessLeg {
    /// Creates the session as the agent (on behalf of its delegator) and
    /// returns its id — caller-generated on the NATS face (the subject and
    /// the envelope id carry it), harness-generated on HTTP.
    async fn create_session(
        &self,
        agent_token: &str,
        env_id: Uuid,
        provider_profile: &str,
        model: Option<&str>,
        tools: &[String],
    ) -> SharedResult<Uuid> {
        match self {
            HarnessLeg::Nats {
                bus,
                iam_base,
                timeout,
            } => {
                let minter = Arc::new(crate::harnesses::nats::IamProofMinter::new(
                    iam_base,
                    agent_token,
                )?);
                let client = crate::harnesses::nats::HarnessCommandClient::new(bus.clone(), minter)
                    .with_source(SERVICE)
                    .with_timeout(*timeout);
                let session_id = Uuid::now_v7();
                client
                    .create_session(session_id, provider_profile, model, "", Some(env_id), tools)
                    .await?;
                Ok(session_id)
            }
            HarnessLeg::Http { url } => {
                HarnessApiClient::new(url, agent_token)?
                    .create_session(Some(env_id), provider_profile, model, tools)
                    .await
            }
        }
    }
}

/// The launcher→sandbox leg: the sandbox's durable NATS command face (the
/// default, ADR-0013) or the documented HTTP alternative. The streaming
/// harness spawn stays HTTP either way — a long-lived NDJSON stream is not
/// a command.
#[derive(Clone)]
enum SandboxLeg {
    /// The sandbox's durable command face over the bus.
    Nats {
        /// The bus the commands ride.
        bus: EventBus,
        /// The iam API base URL (the proof minter).
        iam_base: String,
    },
    /// The documented HTTP alternative.
    Http {
        /// The sandbox daemon base URL.
        url: String,
    },
}

impl SandboxLeg {
    /// The NATS command client for one call, minting proofs with `token`.
    fn nats_client(
        bus: &EventBus,
        iam_base: &str,
        token: &str,
    ) -> SharedResult<aioverload_sandbox::client::CommandClient> {
        let minter = std::sync::Arc::new(aioverload_sandbox::client::IamProofMinter::new(
            iam_base, token,
        )?);
        Ok(
            aioverload_sandbox::client::CommandClient::new(bus.clone(), minter)
                .with_source(SERVICE),
        )
    }

    /// Creates the environment as `token`'s principal.
    async fn create_env(
        &self,
        token: &str,
        manifest: &aioverload_sandbox::manifest::Manifest,
    ) -> SharedResult<aioverload_sandbox::orchestrator::EnvRecord> {
        match self {
            SandboxLeg::Nats { bus, iam_base } => {
                Self::nats_client(bus, iam_base, token)?
                    .create_env(Uuid::now_v7(), Uuid::now_v7(), manifest)
                    .await
            }
            SandboxLeg::Http { url } => {
                SandboxClient::with_bearer_token(url, token)?
                    .create_env(manifest)
                    .await
            }
        }
    }

    /// Copies files into the environment workspace as `token`'s principal.
    async fn copy_in(
        &self,
        token: &str,
        env_id: Uuid,
        files: Vec<aioverload_sandbox::http::FilePayload>,
    ) -> SharedResult<()> {
        match self {
            SandboxLeg::Nats { bus, iam_base } => {
                let files = files
                    .into_iter()
                    .map(|file| aioverload_sandbox::commands::CommandFile {
                        path: file.path,
                        content_base64: file.content_base64,
                    })
                    .collect();
                Self::nats_client(bus, iam_base, token)?
                    .copy_in(env_id, Uuid::now_v7(), files)
                    .await?;
                Ok(())
            }
            SandboxLeg::Http { url } => {
                SandboxClient::with_bearer_token(url, token)?
                    .copy_in(env_id, files)
                    .await?;
                Ok(())
            }
        }
    }

    /// Runs one setup command in the environment as `token`'s principal.
    async fn exec(
        &self,
        token: &str,
        env_id: Uuid,
        cmd: Vec<String>,
    ) -> SharedResult<aioverload_sandbox::exec::ExecOutcome> {
        match self {
            SandboxLeg::Nats { bus, iam_base } => {
                Self::nats_client(bus, iam_base, token)?
                    .exec(env_id, Uuid::now_v7(), cmd, None)
                    .await
            }
            SandboxLeg::Http { url } => {
                SandboxClient::with_bearer_token(url, token)?
                    .exec(env_id, cmd)
                    .await
            }
        }
    }

    /// Destroys the environment as `token`'s principal.
    async fn destroy_env(&self, token: &str, env_id: Uuid) -> SharedResult<()> {
        match self {
            SandboxLeg::Nats { bus, iam_base } => {
                Self::nats_client(bus, iam_base, token)?
                    .destroy_env(env_id, Uuid::now_v7())
                    .await
            }
            SandboxLeg::Http { url } => {
                SandboxClient::with_bearer_token(url, token)?
                    .destroy_env(env_id)
                    .await
            }
        }
    }
}

impl Launcher {
    /// Assembles the launcher; the sandbox and harness API URLs come from
    /// the configuration.
    #[must_use]
    pub fn new(
        store: Store,
        iam: IamClient,
        registry: crate::config::HarnessRegistry,
        config: Arc<LauncherConfig>,
        events: LauncherEvents,
        artifacts: Option<Artifacts>,
    ) -> Self {
        let profiles = config.profiles.clone();
        let sandbox_url = config.sandbox.url.clone();
        let harness_api_url = config.harness_api.url.clone();
        Launcher {
            store,
            iam,
            sandbox_url,
            harness_api_url,
            registry,
            profiles,
            config,
            events,
            artifacts,
            live: Arc::new(LiveRuns::default()),
        }
    }

    /// The launcher→sandbox leg for one launch. A **service-driven** launch
    /// (the NATS face, whose pipeline credential is the launcher's service
    /// token) rides the sandbox's NATS command face when the transport
    /// allows it: the environment is service-owned, so every command —
    /// create, copy-in, exec, destroy — is proven by the owner, and the
    /// teardown needs no org-admin. A **caller-driven** launch (the HTTP
    /// face) keeps the HTTP leg: the caller owns the environment, and the
    /// org-admin-inert command face could not tear it down anyway.
    fn sandbox_leg(&self, service_driven: bool) -> SandboxLeg {
        if service_driven
            && matches!(
                self.config.sandbox.transport,
                crate::config::SandboxTransport::Nats
            )
        {
            if let Some(bus) = self.events.bus() {
                return SandboxLeg::Nats {
                    bus,
                    iam_base: self.config.iam.url.clone(),
                };
            }
            tracing::warn!(
                "the sandbox transport is NATS but no bus is connected; the sandbox leg falls back to HTTP"
            );
        }
        SandboxLeg::Http {
            url: self.sandbox_url.clone(),
        }
    }

    /// Whether one launch is service-driven: its pipeline credential is the
    /// launcher's own service token (the NATS face), so the environment is
    /// service-owned.
    fn service_driven(&self, caller_token: &str) -> bool {
        self.config.sandbox.service_token.as_deref() == Some(caller_token)
    }

    /// The launcher→harness leg, built from the configuration: NATS when
    /// the transport says so and the bus is connected, HTTP otherwise.
    fn harness_leg(&self) -> HarnessLeg {
        match self.config.harness_api.transport {
            crate::config::HarnessTransport::Nats => {
                if let Some(bus) = self.events.bus() {
                    return HarnessLeg::Nats {
                        bus,
                        iam_base: self.config.iam.url.clone(),
                        timeout: self.config.harness_api.message_timeout(),
                    };
                }
                tracing::warn!(
                    "the harness transport is NATS but no bus is connected; the harness leg falls back to HTTP"
                );
                HarnessLeg::Http {
                    url: self.harness_api_url.clone(),
                }
            }
            crate::config::HarnessTransport::Http => HarnessLeg::Http {
                url: self.harness_api_url.clone(),
            },
        }
    }

    /// The sandbox credential for teardown: the configured service token,
    /// or nothing when unset (the destroy is then attempted with no token
    /// and the failure is warned, named in the log).
    fn teardown_token(&self) -> String {
        self.config
            .sandbox
            .service_token
            .clone()
            .unwrap_or_default()
    }

    /// Launches a run, idempotently when the request carries a caller
    /// `run_id` (ADR-0016): the journal claims the id first-writer-wins,
    /// a redelivery with the same content replays the run's current
    /// record (no second delegation, environment or session), different
    /// content is a conflict, and a crashed creator is reconciled against
    /// the run row — adopted when the run reached a terminal state,
    /// failed honestly when the pipeline died mid-launch (the boot
    /// reconciler closes the dangling run), retried when nothing
    /// persisted. Without a `run_id` the launch is a plain creation.
    ///
    /// # Errors
    ///
    /// [`CommandError::Conflict`] on content mismatch,
    /// [`CommandError::InProgress`] while another instance creates,
    /// [`CommandError::Failed`] naming the pipeline phase that failed —
    /// an unknown harness or profile, a refused delegation, a failed
    /// environment, a refused spawn. The run is recorded as failed on
    /// every path that persisted it.
    pub async fn launch(
        &self,
        caller_token: &str,
        caller_id: Uuid,
        request: &LaunchRequest,
    ) -> Result<OpOutcome<RunRecord>, CommandError> {
        // the workflow coordinates are all-or-none (ADR-0017); an ordinary
        // launch carries none
        request
            .workflow_coordinates()
            .map_err(CommandError::Invalid)?;
        let Some(run_id) = request.run_id else {
            return self
                .launch_pipeline(Uuid::now_v7(), caller_token, caller_id, request)
                .await
                .map(OpOutcome::Executed)
                .map_err(|e| CommandError::Failed(e.to_string()));
        };
        let hash = create_request_hash(run_id, caller_id, request);
        for _ in 0..BEGIN_ATTEMPTS {
            match self
                .store
                .begin_command(run_id, run_id, "create", &hash, CREATE_LEASE)
                .await
                .map_err(internal)?
            {
                BeginCommand::Fresh => {
                    // the id must be free of any run: a run without a
                    // journal row was created plainly (or before
                    // idempotence) and its content cannot be verified —
                    // an honest conflict
                    if self.store.run(run_id).await.map_err(internal)?.is_some() {
                        let error = format!("the run id {run_id} already exists");
                        self.store
                            .fail_command(run_id, false, &error)
                            .await
                            .map_err(internal)?;
                        return Err(CommandError::Conflict(error));
                    }
                    return self
                        .execute_create(run_id, caller_token, caller_id, request)
                        .await;
                }
                BeginCommand::Replay(_) => {
                    // get-or-create tells the truth: the run's current
                    // record (the hash already proved same owner, harness,
                    // profile and prompt)
                    let run = self
                        .store
                        .run(run_id)
                        .await
                        .map_err(internal)?
                        .ok_or_else(|| {
                            internal(format_args!("the completed create of {run_id} has no run"))
                        })?;
                    return Ok(OpOutcome::Replayed(run));
                }
                BeginCommand::ReplayFailure(error) => {
                    return Err(CommandError::Failed(error));
                }
                BeginCommand::InProgress => {
                    return Err(CommandError::InProgress(format!(
                        "the creation of {run_id} is in flight on another instance; retry"
                    )));
                }
                BeginCommand::Conflict => {
                    return Err(CommandError::Conflict(format!(
                        "run id {run_id} already exists with a different owner, harness, profile or prompt"
                    )));
                }
                BeginCommand::Expired => {
                    if !self
                        .store
                        .takeover_expired(run_id, CREATE_LEASE)
                        .await
                        .map_err(internal)?
                    {
                        // a concurrent redelivery settled it: re-read
                        continue;
                    }
                    // the creator crashed: the run row tells the truth
                    match self.store.run(run_id).await.map_err(internal)? {
                        Some(run) if run.status.is_terminal() => {
                            // the outcome is known: adopt it
                            let result = serde_json::to_value(&run)
                                .map_err(|e| internal(format_args!("run record: {e}")))?;
                            self.store
                                .complete_command(run_id, &result)
                                .await
                                .map_err(internal)?;
                            return Ok(OpOutcome::Replayed(run));
                        }
                        Some(_) => {
                            // the pipeline died mid-launch: the boot
                            // reconciler closes the run; the command fails
                            // terminally — never silently re-run
                            let error = format!(
                                "the launcher crashed mid-launch; the run {run_id} is closed by the reconciler — retry with a new run id"
                            );
                            self.store
                                .fail_command(run_id, false, &error)
                                .await
                                .map_err(internal)?;
                            return Err(CommandError::Failed(error));
                        }
                        None => {
                            // crashed before the run persisted: nothing
                            // happened, the create retries cleanly
                            return self
                                .execute_create(run_id, caller_token, caller_id, request)
                                .await;
                        }
                    }
                }
            }
        }
        Err(CommandError::Failed(format!(
            "the creation of {run_id} did not settle"
        )))
    }

    /// The claimed create: run the pipeline, then settle the journal. A
    /// failure after the run persisted is terminal (the failed run is the
    /// record; a retry takes a new run id); a failure before it persisted
    /// is transient (nothing happened, the redelivery retries).
    async fn execute_create(
        &self,
        run_id: Uuid,
        caller_token: &str,
        caller_id: Uuid,
        request: &LaunchRequest,
    ) -> Result<OpOutcome<RunRecord>, CommandError> {
        match self
            .launch_pipeline(run_id, caller_token, caller_id, request)
            .await
        {
            Ok(run) => {
                let result = serde_json::to_value(&run)
                    .map_err(|e| internal(format_args!("run record: {e}")))?;
                self.store
                    .complete_command(run_id, &result)
                    .await
                    .map_err(internal)?;
                Ok(OpOutcome::Executed(run))
            }
            Err(error) => {
                let transient = self
                    .store
                    .run(run_id)
                    .await
                    .map(|run| run.is_none())
                    .unwrap_or(false);
                self.store
                    .fail_command(run_id, transient, &error.to_string())
                    .await
                    .map_err(internal)?;
                Err(CommandError::Failed(error.to_string()))
            }
        }
    }

    /// One launch, through the spawn; the monitoring continues in the
    /// background and the caller holds a running run.
    ///
    /// # Errors
    ///
    /// Returns an error naming the phase that failed — an unknown harness
    /// or profile, a refused delegation, a failed environment, a refused
    /// spawn. The run is recorded as failed on every path.
    async fn launch_pipeline(
        &self,
        run_id: Uuid,
        caller_token: &str,
        caller_id: Uuid,
        request: &LaunchRequest,
    ) -> SharedResult<RunRecord> {
        // an AgentDeployment composes through the same journaled pipeline
        // (ADR-0019, ADR-0020): the spec branches to the composition, which
        // creates the environment with its bridge sidecar, the identity and
        // the D2 session — the journal's replay/conflict/crash discipline
        // covers it unchanged
        if request.deployment.is_some() {
            return self
                .compose_deployment(run_id, caller_token, caller_id, request)
                .await;
        }
        let entry = self.registry.get(&request.harness).ok_or_else(|| {
            format!(
                "no harness `{}` in the catalog; GET /v0/harnesses lists them",
                request.harness
            )
        })?;
        let profile_key = request.profile.clone().unwrap_or_else(|| entry.id.clone());
        let profile = self.profiles.get(&profile_key).ok_or_else(|| {
            format!(
                "no launch profile `{profile_key}` for the harness `{}`",
                entry.id
            )
        })?;

        // the launch face decides the sandbox leg and the environment's
        // owner: a service-driven launch (the NATS face) owns the
        // environment with the service principal and rides the NATS leg; a
        // caller-driven launch (the HTTP face) owns it with the caller and
        // keeps the HTTP leg
        let service_driven = self.service_driven(caller_token);
        let sandbox_leg = self.sandbox_leg(service_driven);
        let workflow = request
            .workflow_coordinates()
            .map_err(|e| format!("the workflow coordinates are invalid: {e}"))?;
        self.store
            .create_run(
                run_id,
                caller_id,
                &entry.id,
                entry.kind.as_str(),
                &request.prompt,
                service_driven,
                workflow,
            )
            .await?;
        self.live.open(run_id);
        let failed = |error: String| {
            let store = self.store.clone();
            let live = self.live.clone();
            async move {
                // a launch-time failure owns its fresh run only when its
                // finish lands: a stop that claimed the run first already
                // closed the live channel and published
                if store
                    .finish(run_id, RunStatus::Failed, None, Some(&error))
                    .await
                    .unwrap_or(false)
                {
                    live.close(run_id);
                }
            }
        };

        // 1. the delegation: the agent acts on behalf of the caller with a
        //    strictly smaller subset of the caller's scopes
        let scopes = profile
            .delegation_scopes
            .clone()
            .unwrap_or_else(|| self.config.iam.delegation_scopes.clone());
        let delegation = match self
            .iam
            .create_delegation(
                caller_token,
                &format!("launcher-run-{run_id}"),
                &scopes,
                self.config.iam.delegation_ttl_secs,
            )
            .await
        {
            Ok(delegation) => delegation,
            Err(error) => {
                failed(error.to_string()).await;
                return Err(format!(
                    "the launch of `{}` failed at the delegation: {error}",
                    entry.id
                )
                .into());
            }
        };
        self.store
            .mark_minted(run_id, delegation.agent_id, delegation.delegation_id)
            .await?;

        // 2. the environment, created with the caller's token so the
        //    caller owns it (the NATS leg mints the create proof from the
        //    same token; the HTTP leg presents it as the bearer). No
        //    credential material ever rides into the environment
        //    (ADR-0021 §2): the agent reads nothing it could publish with.
        let manifest = crate::config::profile_manifest(profile, run_id, caller_id)
            .map_err(|e| format!("the profile's manifest is invalid: {e}"))?;
        let env = match sandbox_leg.create_env(caller_token, &manifest).await {
            Ok(env) => env,
            Err(error) => {
                failed(error.to_string()).await;
                return Err(format!(
                    "the launch of `{}` failed at the environment: {error}",
                    entry.id
                )
                .into());
            }
        };

        // 3. provisioning: the runner script, the payloads, the profile's
        //    setup commands
        if let Err(error) = self
            .setup(
                &sandbox_leg,
                caller_token,
                env.env_id,
                entry,
                profile,
                &request.prompt,
            )
            .await
        {
            let _ = sandbox_leg
                .destroy_env(&self.teardown_token(), env.env_id)
                .await;
            failed(error.to_string()).await;
            return Err(format!("the launch of `{}` failed at setup: {error}", entry.id).into());
        }

        // 5. the spawn — ours over the session API, external through the
        //    adapter's exec stream — then the platform knows
        let monitor = self.clone();
        let run = match entry.kind {
            HarnessKind::Ours => {
                let harness_leg = self.harness_leg();
                let provider_profile = profile.provider_profile.as_deref().unwrap_or(&entry.id);
                let session_id = match harness_leg
                    .create_session(
                        &delegation.token,
                        env.env_id,
                        provider_profile,
                        profile.model.as_deref(),
                        &profile.tools,
                    )
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(error) => {
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        failed(error.to_string()).await;
                        return Err(format!(
                            "the launch of `{}` failed at the session: {error}",
                            entry.id
                        )
                        .into());
                    }
                };
                match self
                    .store
                    .mark_spawned(run_id, Some(env.env_id), Some(session_id))
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        // a stop claimed the run mid-launch, before the
                        // environment id was recorded: the stop destroyed
                        // nothing (it saw no environment), so this launch —
                        // the environment's creator — destroys it, never
                        // twice. The harness session never ran a turn; its
                        // record is inert on the daemon.
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        return Err(format!(
                            "the launch of `{}` was stopped while it was launching",
                            entry.id
                        )
                        .into());
                    }
                    Err(error) => {
                        // the store failed and the environment was never
                        // recorded: no reconciler can find it, so destroy
                        // it here before reporting the launch as failed
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        failed(error.to_string()).await;
                        return Err(format!(
                            "the launch of `{}` failed at the spawn record: {error}",
                            entry.id
                        )
                        .into());
                    }
                }
                let run = self
                    .store
                    .run(run_id)
                    .await?
                    .ok_or("the run vanished at its spawn")?;
                self.events.launched(&run).await;
                let prompt = request.prompt.clone();
                let agent_token = delegation.token.clone();
                tokio::spawn(async move {
                    let result = match harness_leg {
                        HarnessLeg::Nats { .. } => {
                            monitor
                                .monitor_ours_nats(
                                    run_id,
                                    harness_leg,
                                    agent_token,
                                    session_id,
                                    &prompt,
                                )
                                .await
                        }
                        HarnessLeg::Http { .. } => {
                            let client = match HarnessApiClient::new(
                                &monitor.harness_api_url,
                                &agent_token,
                            ) {
                                Ok(client) => client,
                                Err(error) => {
                                    tracing::error!(error = %error, run = %run_id, "building the harness client failed");
                                    return;
                                }
                            };
                            monitor
                                .monitor_ours(run_id, client, session_id, &prompt)
                                .await
                        }
                    };
                    if let Err(error) = result {
                        tracing::error!(error = %error, run = %run_id, "monitoring the run failed");
                    }
                });
                run
            }
            kind => {
                let adapter = harnesses::adapter_for(kind)?;
                let inputs = LaunchInputs {
                    entry,
                    profile,
                    prompt: &request.prompt,
                    cwd: harnesses::WORKSPACE,
                    run_id,
                };
                let plan = adapter.plan(&inputs)?;
                let (spawn_tx, spawn_rx) = tokio::sync::oneshot::channel();
                let (events_tx, events_rx) = tokio::sync::mpsc::channel::<ExecEvent>(64);
                let agent_token = delegation.token.clone();
                // the harness spawn stays HTTP either way: it is a
                // long-lived NDJSON stream the run's live output rides —
                // not a command (the NATS exec collects its result)
                let sandbox_url = self.sandbox_url.clone();
                let env_id = env.env_id;
                tokio::spawn(async move {
                    if let Err(error) = pump_exec_stream(
                        &sandbox_url,
                        &agent_token,
                        env_id,
                        &plan.exec_command(),
                        spawn_tx,
                        events_tx,
                    )
                    .await
                    {
                        tracing::error!(error = %error, env = %env_id, "the harness exec stream failed");
                    }
                });
                // the spawn confirms when the sandbox accepts the exec —
                // a refusal fails the launch here and now
                match spawn_rx.await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        let error = error.to_string();
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        failed(error.clone()).await;
                        return Err(format!(
                            "the launch of `{}` failed at the spawn: {error}",
                            entry.id
                        )
                        .into());
                    }
                    Err(error) => {
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        failed(error.to_string()).await;
                        return Err(format!(
                            "the launch of `{}` failed at the spawn: {error}",
                            entry.id
                        )
                        .into());
                    }
                }
                match self
                    .store
                    .mark_spawned(run_id, Some(env.env_id), None)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        // a stop claimed the run mid-launch, before the
                        // environment id was recorded: the stop destroyed
                        // nothing (it saw no environment), so this launch —
                        // the environment's creator — destroys it, never
                        // twice; the destroy kills the just-spawned harness
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        return Err(format!(
                            "the launch of `{}` was stopped while it was launching",
                            entry.id
                        )
                        .into());
                    }
                    Err(error) => {
                        // the store failed and the environment was never
                        // recorded: no reconciler can find it, so destroy
                        // it here before reporting the launch as failed
                        let _ = sandbox_leg
                            .destroy_env(&self.teardown_token(), env.env_id)
                            .await;
                        failed(error.to_string()).await;
                        return Err(format!(
                            "the launch of `{}` failed at the spawn record: {error}",
                            entry.id
                        )
                        .into());
                    }
                }
                let run = self
                    .store
                    .run(run_id)
                    .await?
                    .ok_or("the run vanished at its spawn")?;
                self.events.launched(&run).await;
                let started = std::time::Instant::now();
                tokio::spawn(async move {
                    if let Err(error) = monitor
                        .monitor_external(run_id, kind, adapter, events_rx, started)
                        .await
                    {
                        tracing::error!(error = %error, run = %run_id, "monitoring the run failed");
                    }
                });
                run
            }
        };
        Ok(run)
    }

    /// Provisioning: the runner script and the payloads into the workspace,
    /// then the profile's setup commands. No credential material ever rides
    /// into the environment (ADR-0021 §2 — the classic `nats.creds` drop is
    /// removed: nothing the agent can read may publish on the bus).
    async fn setup(
        &self,
        sandbox_leg: &SandboxLeg,
        caller_token: &str,
        env_id: Uuid,
        entry: &crate::config::HarnessEntry,
        profile: &crate::config::HarnessProfile,
        prompt: &str,
    ) -> SharedResult<()> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let mut files = Vec::new();
        // ours is driven through its session API — no runner script
        // rides into its environment; the external adapters compose
        // their driver from the catalog data
        if !matches!(entry.kind, HarnessKind::Ours) {
            let adapter = harnesses::adapter_for(entry.kind)?;
            let inputs = LaunchInputs {
                entry,
                profile,
                // the payloads copied here (the ACP followup, the pi
                // stdin) carry the real prompt: the harness reads its
                // prompt from them, not from the argv
                prompt,
                cwd: harnesses::WORKSPACE,
                run_id: Uuid::now_v7(),
            };
            let plan = adapter
                .plan(&inputs)
                .map_err(|e| format!("the catalog entry and the profile do not compose: {e}"))?;
            files.push(aioverload_sandbox::http::FilePayload {
                path: format!("{}/{}", harnesses::LAUNCHER_DIR, harnesses::RUNNER_SCRIPT),
                content_base64: engine.encode(plan.runner_script()),
            });
            if let Some(stdin) = &plan.stdin {
                files.push(aioverload_sandbox::http::FilePayload {
                    path: format!("{}/{}", harnesses::LAUNCHER_DIR, harnesses::STDIN_PAYLOAD),
                    content_base64: engine.encode(stdin),
                });
            }
            if let Some(followup) = &plan.stdin_after_session {
                files.push(aioverload_sandbox::http::FilePayload {
                    path: format!(
                        "{}/{}",
                        harnesses::LAUNCHER_DIR,
                        harnesses::FOLLOWUP_PAYLOAD
                    ),
                    content_base64: engine.encode(followup),
                });
            }
        }
        sandbox_leg.copy_in(caller_token, env_id, files).await?;
        for command in &profile.setup_commands {
            let words = shlex_split(command)
                .ok_or_else(|| format!("a setup command cannot be split into words: {command}"))?;
            let outcome = sandbox_leg.exec(caller_token, env_id, words).await?;
            if outcome.exit_code != 0 {
                return Err(format!(
                    "the setup command `{command}` failed with exit code {}",
                    outcome.exit_code
                )
                .into());
            }
        }
        Ok(())
    }

    /// The external monitoring half: the exec stream's chunks parse
    /// through the adapter into run events — recorded, broadcast, kept for
    /// the artifact — and the exit finalizes the run.
    async fn monitor_external(
        &self,
        run_id: Uuid,
        kind: HarnessKind,
        adapter: &'static dyn harnesses::HarnessAdapter,
        mut events: tokio::sync::mpsc::Receiver<ExecEvent>,
        started: std::time::Instant,
    ) -> SharedResult<()> {
        let mut seq = self.store.last_seq(run_id).await?;
        let mut raw_lines = Vec::new();
        let mut exit: Option<i32> = None;
        while let Some(event) = events.recv().await {
            match event {
                ExecEvent::Stdout { text } => {
                    for line in text.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        raw_lines.push(line.to_string());
                        let mut parsed = Vec::new();
                        adapter.parse_line(line, &mut parsed);
                        for run_event in parsed {
                            seq += 1;
                            self.record(run_id, seq, run_event).await?;
                        }
                    }
                }
                ExecEvent::Stderr { text } => {
                    seq += 1;
                    self.record(
                        run_id,
                        seq,
                        RunEvent::new(RunEvent::LOG, serde_json::json!({ "stderr": text })),
                    )
                    .await?;
                }
                ExecEvent::Exit { code } => {
                    seq += 1;
                    self.record(
                        run_id,
                        seq,
                        RunEvent::new(RunEvent::EXIT, serde_json::json!({ "code": code })),
                    )
                    .await?;
                    exit = Some(code);
                    break;
                }
            }
        }
        let _ = kind;
        match exit {
            Some(0) => self
                .finalize(
                    run_id,
                    RunStatus::Succeeded,
                    Some(0),
                    None,
                    started,
                    raw_lines,
                )
                .await
                .map(|_| ()),
            Some(code) => self
                .finalize(
                    run_id,
                    RunStatus::Failed,
                    Some(code),
                    Some(&format!("the harness exited with code {code}")),
                    started,
                    raw_lines,
                )
                .await
                .map(|_| ()),
            None => self
                .finalize(
                    run_id,
                    RunStatus::Failed,
                    None,
                    Some("the harness stream ended without an exit event"),
                    started,
                    raw_lines,
                )
                .await
                .map(|_| ()),
        }
    }

    /// The ours monitoring half: one turn over the session API, its events
    /// recorded and broadcast as they arrive, then the finalize.
    async fn monitor_ours(
        &self,
        run_id: Uuid,
        client: HarnessApiClient,
        session_id: Uuid,
        prompt: &str,
    ) -> SharedResult<()> {
        let started = std::time::Instant::now();
        let start_seq = self.store.last_seq(run_id).await?;
        let raw_lines: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RunEvent>();
        let store = self.store.clone();
        let live = self.live.clone();
        let mut seq = start_seq;
        // the recorder drains as events arrive: durable record plus live
        // broadcast, in order — refused once the run closes underneath
        let recorder = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                seq += 1;
                match store.append_event(run_id, seq, &event).await {
                    Ok(true) => live.publish(run_id, &SequencedEvent { seq, event }),
                    Ok(false) => {} // the run is terminal: no more content
                    Err(e) => {
                        tracing::warn!(error = %e, run = %run_id, "an event could not be recorded");
                    }
                }
            }
        });
        let raw = Arc::clone(&raw_lines);
        let result = client
            .send_message_stream(session_id, prompt, move |event| {
                if let Ok(mut lines) = raw.lock() {
                    lines.push(serde_json::to_string(&event).unwrap_or_default());
                }
                let _ = tx.send(event);
            })
            .await;
        // the closure is gone with the stream: the sender dropped, the
        // recorder drains and ends
        let _ = recorder.await;
        let raw_lines = raw_lines
            .lock()
            .map(|mut lines| std::mem::take(&mut *lines))
            .unwrap_or_default();
        let status = if result.is_ok() {
            RunStatus::Succeeded
        } else {
            RunStatus::Failed
        };
        let error = result.err().map(|e| e.to_string());
        self.finalize(run_id, status, None, error.as_deref(), started, raw_lines)
            .await
            .map(|_| ())
    }

    /// The ours monitoring half over the NATS command face: one `message`
    /// command carries the prompt and awaits the whole turn, whose events
    /// the reply carries back — recorded and broadcast on arrival (the
    /// turn's live stream is a documented HTTP-only feature), then the
    /// finalize. The command id is distinct from the session id, and the
    /// proof is minted from the agent's delegated token — no durable
    /// bearer crosses the bus.
    async fn monitor_ours_nats(
        &self,
        run_id: Uuid,
        harness_leg: HarnessLeg,
        agent_token: String,
        session_id: Uuid,
        prompt: &str,
    ) -> SharedResult<()> {
        let HarnessLeg::Nats {
            bus,
            iam_base,
            timeout,
        } = harness_leg
        else {
            return Err("monitor_ours_nats called on a non-NATS leg".into());
        };
        let started = std::time::Instant::now();
        let minter = Arc::new(crate::harnesses::nats::IamProofMinter::new(
            &iam_base,
            &agent_token,
        )?);
        let client = crate::harnesses::nats::HarnessCommandClient::new(bus, minter)
            .with_source(SERVICE)
            .with_timeout(timeout);
        let command_id = Uuid::now_v7();
        let reply = client.send_message(session_id, command_id, prompt).await;
        let mut seq = self.store.last_seq(run_id).await?;
        let mut raw_lines = Vec::new();
        let (status, error) = match reply {
            Ok(reply) => {
                for event in reply.events {
                    seq += 1;
                    raw_lines.push(serde_json::to_string(&event).unwrap_or_default());
                    self.record(run_id, seq, event).await?;
                }
                if reply.outcome == "answered" {
                    (RunStatus::Succeeded, None)
                } else {
                    (
                        RunStatus::Failed,
                        Some(format!("the turn ended with outcome `{}`", reply.outcome)),
                    )
                }
            }
            Err(error) => (RunStatus::Failed, Some(error.to_string())),
        };
        self.finalize(run_id, status, None, error.as_deref(), started, raw_lines)
            .await
            .map(|_| ())
    }

    /// Records one run event durably and on the live channel — unless the
    /// run already closed: a terminal run records no more content, and the
    /// refusal is atomic across replicas.
    pub(crate) async fn record(&self, run_id: Uuid, seq: i64, event: RunEvent) -> SharedResult<()> {
        if self.store.append_event(run_id, seq, &event).await? {
            self.live.publish(run_id, &SequencedEvent { seq, event });
        }
        Ok(())
    }

    /// The terminal phase: upload the artifacts, finish the run, destroy
    /// the environment, close the live channel, emit `run.v0.completed`.
    pub(crate) async fn finalize(
        &self,
        run_id: Uuid,
        status: RunStatus,
        exit_code: Option<i32>,
        error: Option<&str>,
        started: std::time::Instant,
        raw_lines: Vec<String>,
    ) -> SharedResult<Option<RunRecord>> {
        // the terminal transition is first-writer-wins: a stop that raced
        // the monitor claimed the run already — it drives the graceful
        // session stop, the destroy and the publish, so the losing
        // finalizer does none of it. It still closes its own live channel:
        // the stop's close cannot reach this replica's.
        if !self.store.finish(run_id, status, exit_code, error).await? {
            self.live.close(run_id);
            return Ok(None);
        }
        if let Some(artifacts) = &self.artifacts
            && let Err(e) = artifacts
                .upload_run_logs(&self.store, run_id, &raw_lines)
                .await
        {
            tracing::warn!(error = %e, run = %run_id, "uploading the run logs failed");
        }
        let run = self.store.run(run_id).await?;
        if let Some(run) = &run {
            if let Some(env_id) = run.env_id {
                // the environment dies with the run: nothing outlives the
                // exit; the teardown credential is the launcher's own
                self.destroy_run_env(run_id, env_id).await;
            }
            self.live.close(run_id);
            self.events
                .completed(run, Some(started.elapsed().as_millis() as u64))
                .await;
        }
        Ok(run)
    }

    /// Stops a run, idempotently when the caller supplies a `command_id`
    /// (ADR-0016): the journal claims the command first-writer-wins, a
    /// redelivery replays the stored record, and a crashed stop is
    /// reconciled by re-executing — the stop is idempotent by run id (the
    /// claim, the graceful session stop and the destroy are all guarded),
    /// so re-running it never doubles. Without a `command_id` the stop is
    /// the plain R0 stop, already idempotent by run id.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotFound`] when no run has this id,
    /// [`CommandError::Conflict`] on a reused command id,
    /// [`CommandError::InProgress`] while another instance stops,
    /// [`CommandError::Failed`] otherwise.
    pub async fn stop(
        &self,
        run_id: Uuid,
        command_id: Option<Uuid>,
        caller_token: Option<&str>,
    ) -> Result<OpOutcome<RunRecord>, CommandError> {
        let Some(command_id) = command_id else {
            return self
                .stop_plain(run_id, caller_token)
                .await
                .map(OpOutcome::Executed)
                .map_err(|e| CommandError::Failed(e.to_string()));
        };
        let hash = stop_request_hash(run_id);
        for _ in 0..BEGIN_ATTEMPTS {
            match self
                .store
                .begin_command(command_id, run_id, "stop", &hash, STOP_LEASE)
                .await
                .map_err(internal)?
            {
                BeginCommand::Fresh => {
                    if self.store.run(run_id).await.map_err(internal)?.is_none() {
                        let error = format!("no run {run_id}");
                        self.store
                            .fail_command(command_id, false, &error)
                            .await
                            .map_err(internal)?;
                        return Err(CommandError::NotFound(error));
                    }
                    return self.execute_stop(run_id, command_id, caller_token).await;
                }
                BeginCommand::Replay(result) => {
                    let run: RunRecord = serde_json::from_value(result)
                        .map_err(|e| internal(format_args!("the stored stop result: {e}")))?;
                    return Ok(OpOutcome::Replayed(run));
                }
                BeginCommand::ReplayFailure(error) => {
                    if error.starts_with("no run") {
                        return Err(CommandError::NotFound(error));
                    }
                    return Err(CommandError::Failed(error));
                }
                BeginCommand::InProgress => {
                    return Err(CommandError::InProgress(format!(
                        "the stop of {run_id} is in flight on another instance; retry"
                    )));
                }
                BeginCommand::Conflict => {
                    return Err(CommandError::Conflict(format!(
                        "command id {command_id} already exists with a different request"
                    )));
                }
                BeginCommand::Expired => {
                    if !self
                        .store
                        .takeover_expired(command_id, STOP_LEASE)
                        .await
                        .map_err(internal)?
                    {
                        // a concurrent redelivery settled it: re-read
                        continue;
                    }
                    // the stop is idempotent by run id: re-executing it
                    // never doubles — the claim, the graceful session stop
                    // and the destroy are all guarded
                    return self.execute_stop(run_id, command_id, caller_token).await;
                }
            }
        }
        Err(CommandError::Failed(format!(
            "the stop of {run_id} did not settle"
        )))
    }

    /// The claimed stop: execute it, then settle the journal. A stop
    /// failure leaves no partial effect (the run state decides what
    /// happened), so it is retryable.
    async fn execute_stop(
        &self,
        run_id: Uuid,
        command_id: Uuid,
        caller_token: Option<&str>,
    ) -> Result<OpOutcome<RunRecord>, CommandError> {
        match self.stop_plain(run_id, caller_token).await {
            Ok(run) => {
                let result = serde_json::to_value(&run)
                    .map_err(|e| internal(format_args!("run record: {e}")))?;
                self.store
                    .complete_command(command_id, &result)
                    .await
                    .map_err(internal)?;
                Ok(OpOutcome::Executed(run))
            }
            Err(error) => {
                self.store
                    .fail_command(command_id, true, &error.to_string())
                    .await
                    .map_err(internal)?;
                Err(CommandError::Failed(error.to_string()))
            }
        }
    }

    /// Stops a run: the claiming stop drives the graceful session stop
    /// (ours — the harness cancels the turn, then gets a bounded grace to
    /// wind it down), closes the run as `stopped`, destroys the
    /// environment and emits `run.v0.completed` once. The claim is
    /// first-writer-wins ([`Store::begin_stop`]): a stop that loses — the
    /// run already terminal, or another stop driving — only reads the
    /// record back. From `stopping` only this stop's `stopped` may land,
    /// so the monitor's racing finalize is refused and does none of the
    /// cleanup: the environment dies exactly once, the event publishes
    /// exactly once, however the race interleaves — across replicas too,
    /// the guards ride the SQL.
    ///
    /// # Errors
    ///
    /// Returns an error when no run has this id or the store transition
    /// fails.
    async fn stop_plain(
        &self,
        run_id: Uuid,
        caller_token: Option<&str>,
    ) -> SharedResult<RunRecord> {
        if !self.store.begin_stop(run_id).await? {
            // the losing stop: no such run, already terminal, or another
            // stop claimed it — the winner owns the cleanup, the caller
            // reads the record as it stands (or misses it)
            return self
                .store
                .run(run_id)
                .await?
                .ok_or_else(|| format!("no run {run_id}").into());
        }
        // read after the claim: a spawn that landed before the claim
        // recorded the environment (and the session) this stop must clean
        // up — and no spawn can land now, the claim holds the run in
        // `stopping`
        let run = self
            .store
            .run(run_id)
            .await?
            .ok_or_else(|| format!("no run {run_id}"))?;
        // this stop owns the run: the graceful stop first — via the bridge
        // for a deployment (ADR-0019), via the harness session stop for a
        // plain ours run — while the wind-down events still record
        if let Some(deployment) = self.store.deployment_for_run(run_id).await? {
            self.stop_deployment_via_bridge(deployment.deployment_id, caller_token)
                .await;
            // ADR-0021 §7: the credential revoke (and the transport push)
            // follows the graceful leg — revoking first would make the
            // stop command unreachable — and the forced destroy below runs
            // regardless of the revoke's outcome
            self.revoke_deployment_credential(deployment.deployment_id, caller_token)
                .await;
        } else if let Some(session_id) = run.session_id {
            self.stop_harness_session(session_id).await;
        }
        // from `stopping` only `stopped` may land: the transition is the
        // stop's unless the store fails
        if !self
            .store
            .finish(run_id, RunStatus::Stopped, None, Some("stopped by request"))
            .await?
        {
            return self
                .store
                .run(run_id)
                .await?
                .ok_or_else(|| format!("no run {run_id}").into());
        }
        if let Some(env_id) = run.env_id {
            self.destroy_run_env(run_id, env_id).await;
        }
        self.live.close(run_id);
        let run = self
            .store
            .run(run_id)
            .await?
            .ok_or_else(|| format!("no run {run_id}"))?;
        self.events.completed(&run, None).await;
        Ok(run)
    }

    /// The graceful half of a stop for an ours run: the harness cancels
    /// the session's turn, then gets the bounded grace to wind it down.
    /// Best effort, honestly: no service token, an absent session, a
    /// refused or timed-out call never block the destroy that follows —
    /// each is named in the log.
    async fn stop_harness_session(&self, session_id: Uuid) {
        let Some(token) = self.config.harness_api.service_token.clone() else {
            tracing::warn!(
                session = %session_id,
                "no harness service token configured: the session stop is skipped, the environment destroy is the only stop"
            );
            return;
        };
        // the NATS leg stops the turn over the command face when the
        // transport says so; the proof is minted from the service token,
        // whose org-admin role is inert on the command face — so the stop
        // only reaches sessions the service itself owns (a service-driven
        // launch), and a caller-owned session honestly falls back to the
        // destroy, exactly like a failed HTTP stop
        if matches!(
            self.config.harness_api.transport,
            crate::config::HarnessTransport::Nats
        ) && let Some(bus) = self.events.bus()
        {
            let minter =
                match crate::harnesses::nats::IamProofMinter::new(&self.config.iam.url, &token) {
                    Ok(minter) => minter,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            session = %session_id,
                            "building the proof minter for the session stop failed"
                        );
                        return;
                    }
                };
            let client = crate::harnesses::nats::HarnessCommandClient::new(bus, Arc::new(minter))
                .with_source(SERVICE)
                .with_timeout(self.config.harness_api.stop_timeout());
            match client.stop_session(session_id, Uuid::now_v7()).await {
                Ok(true) => {
                    // the bounded grace: the harness winds the cancelled
                    // turn down before the destroy kills what is left
                    tokio::time::sleep(self.config.harness_api.stop_grace()).await;
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        session = %session_id,
                        "the NATS session stop failed (a caller-owned session's org-admin proof is inert on the command face): the destroy proceeds as the only stop"
                    );
                }
            }
            return;
        }
        let client = match HarnessApiClient::new(&self.harness_api_url, &token) {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    session = %session_id,
                    "building the harness client for the session stop failed"
                );
                return;
            }
        };
        match client
            .stop_session(session_id, self.config.harness_api.stop_timeout())
            .await
        {
            Ok(SessionStop::Stopped) => {
                // the bounded grace: the harness winds the cancelled turn
                // down before the destroy kills what is left
                tokio::time::sleep(self.config.harness_api.stop_grace()).await;
            }
            Ok(SessionStop::NoActiveTurn) => {}
            Ok(SessionStop::UnknownSession) => {
                tracing::info!(
                    session = %session_id,
                    "the harness knows no such session: the destroy proceeds"
                );
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    session = %session_id,
                    "the session stop failed: the destroy proceeds as the only stop"
                );
            }
        }
    }

    /// Destroys one recorded environment with the launcher's teardown
    /// credential and confirms it (`env_destroyed`), so the reconciler's
    /// sweep never retries a confirmed destroy. The leg follows the
    /// environment's ownership: a service-owned environment (a
    /// service-driven launch) is destroyed over the NATS command face with
    /// the service's own proof — the owner, no org-admin — while a
    /// caller-owned one goes over HTTP with the org-admin bearer (the
    /// command face's org-admin arm is inert: proofs carry no roles). A
    /// failed destroy leaves the marker unset — the sweep retries it at
    /// the next boot; an already-gone environment is confirmed as the
    /// goal state.
    async fn destroy_run_env(&self, run_id: Uuid, env_id: Uuid) -> EnvDestroy {
        let service_owned = self.store.env_service_owned(run_id).await.unwrap_or(false);
        let leg = self.sandbox_leg(service_owned);
        match leg.destroy_env(&self.teardown_token(), env_id).await {
            Ok(()) => {
                self.confirm_env_destroyed(run_id, env_id).await;
                EnvDestroy::Confirmed
            }
            Err(error) if env_already_gone(&error.to_string()) => {
                self.confirm_env_destroyed(run_id, env_id).await;
                EnvDestroy::AlreadyGone
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    run = %run_id,
                    env = %env_id,
                    "destroying the run's environment failed; the reconciler's sweep retries it"
                );
                EnvDestroy::Failed
            }
        }
    }

    /// The destroy confirmation, best effort: a failed confirmation leaves
    /// the marker unset and the sweep re-asks — a 404 then confirms.
    async fn confirm_env_destroyed(&self, run_id: Uuid, env_id: Uuid) {
        if let Err(error) = self.store.mark_env_destroyed(run_id).await {
            tracing::warn!(
                error = %error,
                run = %run_id,
                env = %env_id,
                "confirming the environment destroy failed; the sweep re-asks"
            );
        }
    }

    /// The boot reconciler: the store is the source of truth a crashed
    /// launcher resumes from. Every run left non-terminal by a dead
    /// launcher process is closed — its harness can no longer be driven
    /// (an exec-spawned one died with the launcher's exec stream; an ours
    /// session lost its driver) — and the environment left behind is
    /// destroyed. A run left in `stopping` closes as `stopped` (the stop
    /// was claimed; only its terminal transition may land), every other
    /// dangling run as `failed`. Then the sweep: terminal runs whose
    /// environment destroy never confirmed are retried — the marker,
    /// never a guess, decides, so a confirmed environment is never
    /// destroyed twice and an environment the launcher's runs do not
    /// reference is never touched.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot answer.
    pub async fn reconcile(&self) -> SharedResult<usize> {
        let dangling = self.store.non_terminal().await?;
        let mut closed = 0;
        for run in dangling {
            let env_gone = match run.env_id {
                None => true,
                Some(env_id) => !matches!(
                    self.destroy_run_env(run.id, env_id).await,
                    EnvDestroy::Failed
                ),
            };
            let (status, reason) = if run.status == RunStatus::Stopping {
                (
                    RunStatus::Stopped,
                    "the launcher restarted while the run was stopping".to_string(),
                )
            } else if run.env_id.is_none() {
                (
                    RunStatus::Failed,
                    "the launcher restarted mid-launch; the launch never completed".to_string(),
                )
            } else if env_gone {
                (
                    RunStatus::Failed,
                    "the launcher restarted; the harness can no longer be driven".to_string(),
                )
            } else {
                (
                    RunStatus::Failed,
                    "the launcher restarted; destroying the environment failed and is retried at the next boot"
                        .to_string(),
                )
            };
            if self
                .store
                .finish(run.id, status, None, Some(&reason))
                .await?
            {
                self.live.close(run.id);
                closed += 1;
            }
        }
        for pending in self.store.env_destroy_pending().await? {
            self.destroy_run_env(pending.run_id, pending.env_id).await;
        }
        Ok(closed)
    }
}

/// The outcome of one environment destroy, for the reconciler's reason
/// strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvDestroy {
    /// The destroy succeeded and is confirmed.
    Confirmed,
    /// The environment was already gone; confirmed as the goal state.
    AlreadyGone,
    /// The destroy failed; the reconciler's sweep retries it.
    Failed,
}

/// Whether a destroy error means the environment is already gone — the
/// goal state, confirmed rather than retried. The HTTP client's error
/// carries the status ("the sandbox daemon returned 404 ..."); the NATS
/// command face answers its honest "no such environment" — both name the
/// same absence.
fn env_already_gone(error: &str) -> bool {
    error.contains("returned 404") || error.contains("no such environment")
}

/// Pumps one sandbox exec stream: opens the exec request with the agent's
/// token, confirms the spawn the moment the sandbox accepts it, then
/// relays every NDJSON event chunk until the stream ends. A refusal or a
/// transport failure reaches the spawn confirmation as an error.
async fn pump_exec_stream(
    sandbox_url: &str,
    token: &str,
    env_id: Uuid,
    cmd: &[String],
    spawn_tx: tokio::sync::oneshot::Sender<SharedResult<()>>,
    events_tx: tokio::sync::mpsc::Sender<ExecEvent>,
) -> SharedResult<()> {
    use futures::StreamExt;
    let mut url = reqwest::Url::parse(sandbox_url)
        .map_err(|e| format!("the sandbox URL `{sandbox_url}` is invalid: {e}"))?;
    url.path_segments_mut()
        .map_err(|_| "the sandbox URL has no path segments".to_string())?
        .extend(["v0", "envs", &env_id.to_string(), "exec"]);
    let client = reqwest::Client::builder().build()?;
    let response = client
        .post(url)
        .bearer_auth(token)
        .json(&aioverload_sandbox::http::ExecRequest {
            cmd: cmd.to_vec(),
            working_dir: None,
            // the streaming harness spawn is not a journaled command: it
            // is a long-lived NDJSON stream, not a request-reply
            command_id: None,
        })
        .send()
        .await
        .map_err(|e| format!("the sandbox daemon is unreachable: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let error = format!("the sandbox daemon refused the exec: {status} {body}");
        let _ = spawn_tx.send(Err(error.clone().into()));
        return Err(error.into());
    }
    // the process spawned: the launcher can mark the run running
    if spawn_tx.send(Ok(())).is_err() {
        return Err("the launch went away while the harness spawned".into());
    }
    let mut buffer = String::new();
    let mut stream = response.bytes_stream();
    let mut sent_exit = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("the exec stream failed: {e}"))?;
        buffer.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(newline) = buffer.find('\n') {
            let line: String = buffer.drain(..=newline).collect();
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<ExecEvent>(line) {
                Ok(event) => {
                    if matches!(event, ExecEvent::Exit { .. }) {
                        sent_exit = true;
                    }
                    if events_tx.send(event).await.is_err() {
                        return Ok(()); // the monitor went away; nothing to relay
                    }
                }
                Err(_) => {
                    // a malformed line is relayed as stderr-shaped log
                    let _ = events_tx
                        .send(ExecEvent::Stderr {
                            text: format!("unparsable exec stream line: {line}"),
                        })
                        .await;
                }
            }
        }
    }
    if !sent_exit {
        let _ = events_tx
            .send(ExecEvent::Stderr {
                text: "the exec stream ended without an exit event".to_string(),
            })
            .await;
    }
    Ok(())
}

/// A minimal word splitter for the profile's setup commands: the rule is
/// `sh`'s word splitting for the simple case (whitespace, no quoting
/// tricks) — a profile needing shell features wants a script in the image,
/// not a setup line, so quotes and backslashes refuse rather than surprise.
#[must_use]
pub fn shlex_split(command: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    for character in command.chars() {
        if character.is_whitespace() {
            if in_word {
                words.push(std::mem::take(&mut current));
                in_word = false;
            }
        } else {
            if character == '\'' || character == '"' || character == '\\' {
                return None;
            }
            current.push(character);
            in_word = true;
        }
    }
    if in_word {
        words.push(current);
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch_request(job_id: Option<Uuid>) -> LaunchRequest {
        LaunchRequest {
            harness: "ours".to_string(),
            prompt: "the task".to_string(),
            profile: None,
            run_id: None,
            deployment: None,
            job_id,
            workflow_execution_id: job_id,
            step_execution_id: job_id,
        }
    }

    #[test]
    fn workflow_coordinates_are_all_or_none() {
        let ordinary = launch_request(None);
        assert_eq!(ordinary.workflow_coordinates(), Ok(None));
        let job = Uuid::now_v7();
        let mut coordinated = launch_request(Some(job));
        assert_eq!(
            coordinated.workflow_coordinates(),
            Ok(Some((job, job, job))),
            "all three set: the coordinates are accepted"
        );
        coordinated.step_execution_id = None;
        assert!(
            coordinated.workflow_coordinates().is_err(),
            "a missing coordinate is rejected"
        );
        coordinated.workflow_execution_id = None;
        assert!(
            coordinated.workflow_coordinates().is_err(),
            "only one coordinate is rejected"
        );
    }

    #[test]
    fn the_create_hash_covers_the_coordinates() {
        let run_id = Uuid::now_v7();
        let owner = Uuid::now_v7();
        let job = Uuid::now_v7();
        let ordinary = launch_request(None);
        let coordinated = launch_request(Some(job));
        assert_ne!(
            create_request_hash(run_id, owner, &ordinary),
            create_request_hash(run_id, owner, &coordinated),
            "the coordinates change the canonical hash"
        );
        assert_eq!(
            create_request_hash(run_id, owner, &coordinated),
            create_request_hash(run_id, owner, &coordinated),
            "the same coordinates hash identically (replay)"
        );
        let other_job = launch_request(Some(Uuid::now_v7()));
        assert_ne!(
            create_request_hash(run_id, owner, &coordinated),
            create_request_hash(run_id, owner, &other_job),
            "changed coordinates conflict"
        );
    }

    #[test]
    fn setup_commands_split_into_words_or_refuse() {
        assert_eq!(
            shlex_split("npm install -g @anthropic-ai/claude-code"),
            Some(vec![
                "npm".to_string(),
                "install".to_string(),
                "-g".to_string(),
                "@anthropic-ai/claude-code".to_string(),
            ])
        );
        assert_eq!(shlex_split(""), Some(vec![]));
        assert_eq!(shlex_split("   "), Some(vec![]));
        // quoting is a script's job, not a setup line's
        assert_eq!(shlex_split("echo 'hi'"), None);
        assert_eq!(shlex_split("echo \"hi\""), None);
    }

    #[tokio::test]
    async fn the_live_tail_broadcasts_and_closes() {
        let live = LiveRuns::default();
        let run_id = Uuid::now_v7();
        assert!(live.subscribe(run_id).is_none());
        live.open(run_id);
        let mut receiver = live.subscribe(run_id).expect("the live channel");
        let event = SequencedEvent {
            seq: 1,
            event: RunEvent::new(RunEvent::TURN_STARTED, serde_json::json!({})),
        };
        live.publish(run_id, &event);
        assert_eq!(receiver.recv().await.expect("the broadcast"), event);
        live.close(run_id);
        assert!(live.subscribe(run_id).is_none());
    }

    /// The lifecycle payloads compose from a run record.
    #[tokio::test]
    async fn lifecycle_payloads_compose_from_run_records() {
        let events = LauncherEvents::disabled();
        let run = RunRecord {
            id: Uuid::now_v7(),
            owner_id: Uuid::now_v7(),
            harness: "ours".into(),
            harness_kind: "ours".into(),
            prompt: "x".into(),
            status: RunStatus::Succeeded,
            env_id: Some(Uuid::now_v7()),
            session_id: Some(Uuid::now_v7()),
            agent_id: Some(Uuid::now_v7()),
            delegation_id: Some(Uuid::now_v7()),
            exit_code: Some(0),
            error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: Some(Utc::now()),
            job_id: None,
            workflow_execution_id: None,
            step_execution_id: None,
        };
        // best effort with no bus: completes, never panics
        events.launched(&run).await;
        events.completed(&run, Some(1200)).await;
    }
}
