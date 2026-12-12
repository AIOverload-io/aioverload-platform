//! The AgentDeployment composition (ADR-0017, ADR-0019, ADR-0021): one
//! deployed agent composed from a harness profile, a sandbox manifest with
//! its bridge sidecar, and the per-deployment credential — ridden by the
//! existing run create/stop faces, no new launcher face.
//!
//! The composition, per shape:
//!
//! - **D2 (own harness)**: the caller provides the `X→D` delegation (the
//!   route is self-resource, so only the owner delegates); iam's provision
//!   route derives the owner (the delegator) and the agent identity from
//!   the delegation alone and creates the agent's API key itself — no
//!   org-admin call happens anywhere (ADR-0021 §3). The launcher exchanges
//!   that key naming the delegation (the chained exchange →
//!   `on_behalf_of = X`), creates the harness session with that credential
//!   so the harness records `X` as owner, and injects `owner_id`, the
//!   session id, the delegation id and `D`'s key into the bridge spec —
//!   the bridge alone holds the credential.
//! - **D1 (external agent)**: the agent runs in the environment; the bridge
//!   is a sidecar the agent dials. The agent learns its deployment id from
//!   its primary toolset's environment (`DEPLOYMENT_ID`, injected at
//!   creation — non-secret metadata, never a credential).
//!
//! Both shapes provision one account-signed NATS user JWT per deployment
//! through iam's `POST /v0/deployment-credentials` (ADR-0021): the JWT, its
//! stable seed and its expiry are injected into the bridge spec — the
//! bridge renews the JWT at half-life by possession proof, and the stop
//! revokes it. The static scoped pair of the local slice is retired.
//!
//! Two invariants hold unconditionally: the deployment record stores **no
//! secret material** (re-composition re-provisions a fresh credential), and
//! a secret-bearing environment (one whose manifest carries a bridge spec)
//! is created **exclusively through the sandbox HTTP face** — never the
//! NATS command face, so no credential ever enters JetStream.

use std::collections::BTreeMap;

use uuid::Uuid;

use aioverload_shared::tracing;

use aioverload_sandbox::manifest::BridgeSpec;
use aioverload_shared::SharedResult;

use crate::launch::{LaunchRequest, Launcher, RunHeartbeatGuard};
use crate::state::{DeploymentRecord, DeploymentShape, RunRecord};

/// The deployment request: the shape and the D2 identity coordinate. The
/// bridge image and command come from the launcher configuration — the
/// bridge holds the deployment credential, so it is platform-pinned
/// infrastructure, never caller-supplied. The D2 agent identity is derived
/// by iam from the delegation alone (ADR-0021 §3) — a caller-supplied
/// `agent_id` is rejected by the contract's `deny_unknown_fields`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeploymentSpec {
    /// The deployment shape.
    pub shape: DeploymentShape,
    /// D2: the caller-provided `X→D` delegation the deployment derives its
    /// agent identity and owner from.
    #[serde(default)]
    pub delegation_id: Option<Uuid>,
}

impl Launcher {
    /// Composes one AgentDeployment: the run, the environment with its
    /// bridge sidecar, the per-deployment identity, and — for D2 — the
    /// harness session created with the deployment credential so the
    /// harness records the owner. The deployment credential is provisioned
    /// transiently and injected into the bridge only; the record stores no
    /// secret.
    ///
    /// The run id comes from the caller (the launch pipeline's journal
    /// claimed it): a failure after the run persisted marks it `failed`,
    /// exactly like a failed launch — the journal then fails the command
    /// terminally instead of silently re-running it.
    ///
    /// # Errors
    ///
    /// Returns an error naming the phase that failed — a missing delegation
    /// coordinate, a refused key provision, a failed environment or session.
    pub async fn compose_deployment(
        &self,
        run_id: Uuid,
        caller_token: &str,
        caller_id: Uuid,
        request: &LaunchRequest,
        initiator_id: Option<Uuid>,
    ) -> SharedResult<RunRecord> {
        if request.deployment.is_none() {
            return Err("the launch request carries no deployment spec".into());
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
        if self.config.deployment.bridge_image.is_empty() {
            return Err(
                "composing a deployment requires the bridge image (deployment.bridge_image)".into(),
            );
        }

        // the run enters the store first — the deployment's anchor. The
        // environment is created with the caller's credential, so the run
        // is caller-owned: the forced cleanup rides the HTTP org-admin leg.
        let lease = self
            .store
            .create_run(
                run_id,
                caller_id,
                &entry.id,
                entry.kind.as_str(),
                &request.prompt,
                false,
                None,
                initiator_id,
                &self.config.replica.id,
                self.config.replica.lease_ttl(),
            )
            .await?;
        self.live.open(run_id);
        let heartbeat = self.start_run_heartbeat(&lease);

        let result = self
            .compose_deployment_inner(heartbeat, caller_token, caller_id, request, entry, profile)
            .await;
        match result {
            Ok(run) => Ok(run),
            Err(error) => {
                // a composition-time failure owns its fresh run only when
                // its finish lands — the same discipline as a failed launch
                if self
                    .store
                    .finish(
                        &lease,
                        crate::state::RunStatus::Failed,
                        None,
                        Some(&error.to_string()),
                    )
                    .await
                    .unwrap_or(false)
                {
                    self.live.close(run_id);
                }
                Err(error)
            }
        }
    }

    /// The composition after the run persisted: identity, environment,
    /// session, record, monitor.
    async fn compose_deployment_inner(
        &self,
        heartbeat: RunHeartbeatGuard,
        caller_token: &str,
        caller_id: Uuid,
        request: &LaunchRequest,
        entry: &crate::config::HarnessEntry,
        profile: &crate::config::HarnessProfile,
    ) -> SharedResult<RunRecord> {
        let lease = heartbeat.lease().clone();
        let run_id = lease.run_id;
        let spec = request
            .deployment
            .as_ref()
            .ok_or("the launch request carries no deployment spec")?;
        let deployment_id = Uuid::now_v7();
        let session_id = (spec.shape == DeploymentShape::D2).then(Uuid::now_v7);
        let delegation_id = match spec.shape {
            DeploymentShape::D2 => Some(
                spec.delegation_id
                    .ok_or("a d2 deployment requires the caller-provided delegation_id")?,
            ),
            DeploymentShape::D1 => None,
        };

        // both shapes: one account-signed NATS user credential per
        // deployment, provisioned through iam (ADR-0021) — the owner and,
        // for D2, the agent identity derive from the delegation inside iam,
        // and iam creates the agent's API key itself: no org-admin call
        // happens anywhere. The JWT, its stable seed and its expiry are
        // injected into the bridge spec below; the launcher never persists
        // them.
        let credential = self
            .iam
            .provision_deployment_credential(
                caller_token,
                deployment_id,
                spec.shape.as_str(),
                delegation_id,
                session_id,
            )
            .await
            .map_err(|e| format!("provisioning the deployment credential failed: {e}"))?;

        // everything after the provision revokes the credential on failure:
        // a failed composition must not leave a live credential behind
        // (best effort — the revoke is idempotent, and the JWT's short ttl
        // bounds what a failed revoke leaves)
        let composed: SharedResult<RunRecord> = async {
            // D2: the chained exchange of the provisioned API key — the
            // session creation and the monitor ride its token, held in
            // memory only
            let d_token = match spec.shape {
                DeploymentShape::D2 => {
                    let api_key = credential
                        .api_key
                        .as_deref()
                        .ok_or("iam returned no api key for a d2 deployment")?;
                    let exchanged = self
                        .iam
                        .exchange_api_key(api_key, delegation_id.expect("a d2 deployment has a delegation"))
                        .await
                        .map_err(|e| format!("the deployment credential exchange failed: {e}"))?;
                    Some(exchanged.token)
                }
                DeploymentShape::D1 => None,
            };

            // the bridge spec: the bridge-only environment carries the
            // deployment's coordinates, its per-deployment NATS credential
            // and, for D2, its API key — injected into the bridge container
            // only
            let bridge_spec = BridgeSpec {
                image: self.config.deployment.bridge_image.clone(),
                command: self.config.deployment.bridge_command.clone(),
                env: self.bridge_env(
                    deployment_id,
                    caller_id,
                    spec.shape,
                    session_id,
                    delegation_id,
                    credential.api_key.as_deref(),
                    &credential,
                ),
            };
            let mut manifest = crate::config::profile_manifest(profile, run_id, caller_id)
                .map_err(|e| format!("the profile's manifest is invalid: {e}"))?;
            manifest.bridge = Some(bridge_spec);
            // D1: the agent learns its deployment id from its own container
            // environment at startup — the platform-generated id, injected
            // into the primary toolset's env (ADR-0020's per-toolset
            // follow-up). Non-secret metadata, never a credential; the id is
            // the launcher's own and the insert overwrites, so the caller
            // cannot choose a different one. D2 injects nothing: its agent
            // is the harness session, not a process in the environment.
            if spec.shape == DeploymentShape::D1 {
                let primary = manifest
                    .toolsets
                    .first()
                    .cloned()
                    .ok_or("the deployment profile declares no toolset")?;
                manifest
                    .toolset_env
                    .entry(primary)
                    .or_default()
                    .insert("DEPLOYMENT_ID".to_string(), deployment_id.to_string());
            }

            // the environment is secret-bearing (it carries the bridge
            // spec): it is created exclusively through the sandbox HTTP
            // face, never the NATS command face — no credential enters
            // JetStream
            let env = self
                .create_env_http(caller_token, &manifest)
                .await
                .map_err(|e| format!("the deployment's environment failed: {e}"))?;

            // D2: the harness session is created with the deployment
            // credential (the chained exchange's token), so the harness
            // records the owner
            if let (DeploymentShape::D2, Some(d_token), Some(session_id)) =
                (spec.shape, d_token.as_deref(), session_id)
            {
                self.create_deployment_session(d_token, session_id, env.env_id, profile, entry)
                    .await
                    .map_err(|e| format!("the deployment's session failed: {e}"))?;
            }

            // the record: the ids of what the deployment composes, never
            // the secret material. The D2 agent identity derives inside iam
            // from the delegation (ADR-0021 §3) — the launcher never learns
            // it, so the record carries none.
            self.store
                .create_deployment(&DeploymentRecord {
                    deployment_id,
                    run_id,
                    owner_id: caller_id,
                    shape: spec.shape,
                    env_id: Some(env.env_id),
                    session_id,
                    agent_id: None,
                    delegation_id,
                    created_at: chrono::Utc::now(),
                })
                .await?;

            // the run enters `running`: the deployment is live
            if !self
                .store
                .mark_spawned(&lease, Some(env.env_id), session_id)
                .await?
            {
                if let Ok(client) =
                    aioverload_sandbox::SandboxClient::with_bearer_token(&self.sandbox_url, caller_token)
                {
                    let _ = client.destroy_env(env.env_id).await;
                }
                return Err("the deployment run was claimed by another owner mid-launch".into());
            }
            let run = self
                .store
                .run(run_id)
                .await?
                .ok_or("the run vanished at its deployment")?;
            self.events.launched(&run).await;

            // A deployment is long-lived in both shapes: hold the lease
            // heartbeat until a stop or another epoch closes/adopts the run
            // — never just until D2's initial turn answers.
            let mut stopped = heartbeat.wait_until_stopped();
            if let (DeploymentShape::D2, Some(d_token), Some(session_id)) =
                (spec.shape, d_token, session_id)
            {
                // D2: the monitor drives the initial prompt with the
                // deployment credential (held in memory only, never
                // persisted), then keeps the lease alive for bridge-relayed
                // turns until the stop. An early monitor error leaves no
                // driver behind, so it stops renewal for peer adoption.
                let monitor = self.clone();
                let prompt = request.prompt.clone();
                tokio::spawn(async move {
                    let _guard = heartbeat;
                    match monitor
                        .monitor_deployment(&_guard, d_token, session_id, &prompt)
                        .await
                    {
                        Ok(()) => {
                            let _ = stopped.wait_for(|stopped| *stopped).await;
                        }
                        Err(error) => {
                            tracing::error!(error = %error, run = %run_id, "monitoring the deployment failed");
                            _guard.stop();
                        }
                    }
                });
            } else {
                // D1 spawns no monitor task: the deployment stays `running`
                // until `stop_plain` finishes it, so hold the guard until
                // the run closes or another epoch adopts it.
                tokio::spawn(async move {
                    let _guard = heartbeat;
                    let _ = stopped.wait_for(|stopped| *stopped).await;
                });
            }
            Ok(run)
        }
        .await;
        match composed {
            Err(error) => {
                if let Err(revoke_error) = self
                    .iam
                    .revoke_deployment_credential(caller_token, deployment_id)
                    .await
                {
                    tracing::warn!(
                        error = %revoke_error,
                        deployment = %deployment_id,
                        "the failed composition's credential revoke failed; the JWT's short ttl bounds it"
                    );
                }
                Err(error)
            }
            ok => ok,
        }
    }

    /// The D2 deployment's monitoring half: one `message` command carries
    /// the initial prompt over the harness's command face, with the
    /// deployment credential — the turn's events are recorded on the run.
    /// A deployment is long-lived: the run stays `running` and the
    /// environment stays up after the prompt's turn (the bridge keeps
    /// serving messages); the stop is what closes the run and destroys the
    /// environment. Only a prompt turn that failed closes the run early —
    /// a deployment that never served is failed and cleaned up.
    async fn monitor_deployment(
        &self,
        heartbeat: &RunHeartbeatGuard,
        d_token: String,
        session_id: Uuid,
        prompt: &str,
    ) -> SharedResult<()> {
        let run_id = heartbeat.lease().run_id;
        let bus = self
            .events
            .bus()
            .ok_or("the deployment monitor requires the event bus")?;
        let minter = std::sync::Arc::new(crate::harnesses::nats::IamProofMinter::new(
            &self.config.iam.url,
            &d_token,
        )?);
        let client = crate::harnesses::nats::HarnessCommandClient::new(bus, minter)
            .with_source(crate::launch::SERVICE)
            .with_timeout(self.config.harness_api.message_timeout());
        let started = std::time::Instant::now();
        let reply = client
            .send_message(session_id, Uuid::now_v7(), prompt)
            .await;
        let mut seq = self.store.last_seq(run_id).await?;
        let mut raw_lines = Vec::new();
        let error = match reply {
            Ok(reply) => {
                for event in reply.events {
                    seq += 1;
                    raw_lines.push(serde_json::to_string(&event).unwrap_or_default());
                    if self
                        .record_or_finalize(heartbeat, seq, event, started, &mut raw_lines, None)
                        .await?
                    {
                        return Ok(());
                    }
                }
                if reply.outcome == "answered" {
                    None
                } else {
                    Some(format!("the turn ended with outcome `{}`", reply.outcome))
                }
            }
            Err(error) => Some(error.to_string()),
        };
        if let Some(error) = error {
            // the deployment never served: the run fails and the
            // environment dies with it, exactly like a failed launch. A
            // deployment never carries a workspace (the launch refuses the
            // combination), so there is no change-set to collect.
            self.finalize(
                heartbeat,
                crate::state::RunStatus::Failed,
                None,
                Some(&error),
                started,
                raw_lines,
                None,
            )
            .await
            .map(|_| ())?;
        }
        Ok(())
    }

    /// The graceful half of a deployment stop: publish
    /// `bridge.v0.deployment.<id>.cmd.stop` with the caller's proof and wait
    /// a bounded time for the bridge's reply — the bridge relays the stop to
    /// the agent (D1) or the harness session (D2). Best effort, honestly: a
    /// refused, timed-out or unreachable bridge never blocks the forced
    /// cleanup that follows (the R0 destroy is independent of the bridge).
    /// The proof is minted from the caller's token when the stop came
    /// through the API (the deployment owner), else from the launcher's
    /// service token — whose org-admin role is inert on the command face, so
    /// a caller-owned deployment then falls back to the forced cleanup.
    pub async fn stop_deployment_via_bridge(
        &self,
        deployment_id: Uuid,
        caller_token: Option<&str>,
    ) {
        let Some(bus) = self.events.bus() else {
            tracing::warn!(
                deployment = %deployment_id,
                "no event bus: the graceful bridge stop is skipped, the forced cleanup proceeds"
            );
            return;
        };
        let token = caller_token
            .map(str::to_string)
            .or_else(|| self.config.sandbox.service_token.clone());
        let Some(token) = token else {
            tracing::warn!(
                deployment = %deployment_id,
                "no credential for the graceful bridge stop: the forced cleanup proceeds"
            );
            return;
        };
        let stop: SharedResult<()> = async {
            let minter = std::sync::Arc::new(crate::harnesses::nats::IamProofMinter::new(
                &self.config.iam.url,
                &token,
            )?);
            let subject = aioverload_events::command::command_subject(
                "bridge",
                aioverload_events::subject::Version::V0,
                "deployment",
                deployment_id.to_string(),
                "stop",
            )?;
            let reply_subject = aioverload_events::subject::Subject::new(
                "bridge",
                aioverload_events::subject::Version::V0,
                format!("deployment.{deployment_id}.evt.reply"),
            )?;
            let command_id = Uuid::now_v7();
            let mut envelope = aioverload_events::EventEnvelope::new(
                crate::launch::SERVICE.to_string(),
                serde_json::json!({}),
            );
            envelope.id = command_id;
            envelope = envelope.with_correlation_id(command_id);
            let bytes = serde_json::to_vec(&envelope)
                .map_err(|e| format!("the bridge stop does not serialize: {e}"))?;
            let hash = aioverload_events::command::payload_hash(&bytes);
            let mut replies = bus
                .client()
                .subscribe(reply_subject.to_string())
                .await
                .map_err(|e| format!("subscribing to the bridge reply failed: {e}"))?;
            let proof =
                aioverload_events::command::ProofMinter::mint(&*minter, &subject, &hash).await?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
            headers.insert(
                async_nats::header::NATS_MESSAGE_ID,
                command_id.to_string().as_str(),
            );
            bus.jetstream()
                .publish_with_headers(&subject, headers, bytes)
                .await
                .map_err(|e| format!("publishing the bridge stop failed: {e}"))?;
            let deadline = std::time::Duration::from_secs(10);
            let received = tokio::time::timeout(deadline, async {
                use futures::StreamExt;
                while let Some(message) = replies.next().await {
                    if let Ok(envelope) = serde_json::from_slice::<
                        aioverload_events::EventEnvelope<serde_json::Value>,
                    >(&message.payload)
                        && envelope.correlation_id == Some(command_id)
                    {
                        return Ok(envelope.payload);
                    }
                }
                Err("the bridge reply subscription ended".to_string())
            })
            .await;
            match received {
                Ok(Ok(_reply)) => Ok(()),
                Ok(Err(e)) => Err(e.into()),
                Err(_elapsed) => Err("the graceful bridge stop timed out".into()),
            }
        }
        .await;
        if let Err(error) = stop {
            tracing::warn!(
                error = %error,
                deployment = %deployment_id,
                "the graceful bridge stop failed: the forced cleanup proceeds independently"
            );
        }
    }

    /// The credential half of a deployment stop (ADR-0021 §7): after the
    /// bounded graceful bridge stop — never before it, so the stop command
    /// stays reachable — revoke the deployment credential (and, for D2, its
    /// delegation: the chained exchange dies with it) and push the
    /// transport revocation. Best effort, honestly: a refused or
    /// unreachable iam never blocks the forced cleanup that follows — the
    /// R0 destroy is the cut that never depends on the credential. One
    /// retry: the route is idempotent, and a 502 means revoked-in-IAM with
    /// the transport push failed, which a second call repairs.
    pub async fn revoke_deployment_credential(
        &self,
        deployment_id: Uuid,
        caller_token: Option<&str>,
    ) {
        let token = caller_token
            .map(str::to_string)
            .or_else(|| self.config.sandbox.service_token.clone());
        let Some(token) = token else {
            tracing::warn!(
                deployment = %deployment_id,
                "no credential for the deployment credential revoke: the forced cleanup proceeds"
            );
            return;
        };
        for attempt in 0..2 {
            match self
                .iam
                .revoke_deployment_credential(&token, deployment_id)
                .await
            {
                Ok(()) => return,
                Err(error) if attempt == 0 => {
                    tracing::warn!(
                        error = %error,
                        deployment = %deployment_id,
                        "the deployment credential revoke failed; retrying once"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        deployment = %deployment_id,
                        "the deployment credential revoke failed; the forced cleanup proceeds — the transport cut may lag until the JWT expires"
                    );
                }
            }
        }
    }

    /// Creates the deployment's environment through the sandbox HTTP face —
    /// the ADR-0013 documented synchronous exception for secret-bearing
    /// manifests. A manifest carrying a bridge spec holds the deployment
    /// credential, so it never rides the NATS command face (the sandbox
    /// rejects it there fail-closed); the HTTP face accepts it and never
    /// logs its values.
    async fn create_env_http(
        &self,
        caller_token: &str,
        manifest: &aioverload_sandbox::manifest::Manifest,
    ) -> SharedResult<aioverload_sandbox::orchestrator::EnvRecord> {
        aioverload_sandbox::SandboxClient::with_bearer_token(&self.sandbox_url, caller_token)?
            .create_env(manifest)
            .await
    }

    /// Creates the D2 harness session with the deployment credential (the
    /// chained exchange's token, `on_behalf_of = X`): the harness guard
    /// substitutes the principal to the owner, so the session is owned by
    /// the deployment owner — which is what lets the bridge's relayed
    /// message/stop commands pass the harness `who.owner` check at runtime.
    async fn create_deployment_session(
        &self,
        d_token: &str,
        session_id: Uuid,
        env_id: Uuid,
        profile: &crate::config::HarnessProfile,
        entry: &crate::config::HarnessEntry,
    ) -> SharedResult<()> {
        let bus = self
            .events
            .bus()
            .ok_or("the deployment's session creation requires the event bus")?;
        let minter = std::sync::Arc::new(crate::harnesses::nats::IamProofMinter::new(
            &self.config.iam.url,
            d_token,
        )?);
        let client = crate::harnesses::nats::HarnessCommandClient::new(bus, minter)
            .with_source(crate::launch::SERVICE)
            .with_timeout(self.config.harness_api.message_timeout());
        let provider_profile = profile.provider_profile.as_deref().unwrap_or(&entry.id);
        client
            .create_session(
                session_id,
                provider_profile,
                profile.model.as_deref(),
                "",
                Some(env_id),
                &profile.tools,
            )
            .await
    }

    /// The bridge-only environment of one deployment (ADR-0019 §4,
    /// ADR-0021): the coordinates every bridge needs, the per-deployment
    /// account-signed NATS credential (JWT + stable seed + expiry — the
    /// bridge renews it at half-life by possession proof), plus — for D2
    /// only — the session id, the delegation id and the deployment key. The
    /// key and the seed are the only secrets, and they live here and
    /// nowhere else in the deployment group.
    #[allow(clippy::too_many_arguments)]
    fn bridge_env(
        &self,
        deployment_id: Uuid,
        owner_id: Uuid,
        shape: DeploymentShape,
        session_id: Option<Uuid>,
        delegation_id: Option<Uuid>,
        api_key: Option<&str>,
        credential: &crate::launch::DeploymentCredential,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert(
            "BRIDGE_DEPLOYMENT_ID".to_string(),
            deployment_id.to_string(),
        );
        env.insert("BRIDGE_OWNER_ID".to_string(), owner_id.to_string());
        env.insert("BRIDGE_SHAPE".to_string(), shape.as_str().to_string());
        let iam_url = self
            .config
            .deployment
            .iam_url
            .as_ref()
            .unwrap_or(&self.config.iam.url);
        env.insert("BRIDGE_IAM_URL".to_string(), iam_url.clone());
        let nats_url = self.config.deployment.nats_url.as_ref().or(self
            .config
            .events
            .nats_url
            .as_ref());
        if let Some(nats_url) = nats_url {
            env.insert("BRIDGE_NATS_URL".to_string(), nats_url.clone());
        }
        // the per-deployment bus credential (ADR-0021): the account-signed
        // user JWT, its stable seed and its expiry — injected into the
        // bridge only, like every other BRIDGE_* value. The static scoped
        // pair of the local slice is retired.
        env.insert("BRIDGE_NATS_JWT".to_string(), credential.jwt.clone());
        env.insert("BRIDGE_NATS_SEED".to_string(), credential.seed.clone());
        env.insert(
            "BRIDGE_NATS_JWT_EXPIRES_AT".to_string(),
            credential.expires_at.to_rfc3339(),
        );
        env.insert(
            "BRIDGE_TOKEN_PUBLIC_KEY".to_string(),
            self.config.guard.token_public_key.clone(),
        );
        if shape == DeploymentShape::D2 {
            if let Some(session_id) = session_id {
                env.insert("BRIDGE_SESSION_ID".to_string(), session_id.to_string());
            }
            if let Some(delegation_id) = delegation_id {
                env.insert(
                    "BRIDGE_DELEGATION_ID".to_string(),
                    delegation_id.to_string(),
                );
            }
            if let Some(api_key) = api_key {
                env.insert("BRIDGE_API_KEY".to_string(), api_key.to_string());
            }
        }
        env
    }
}
