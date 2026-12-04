//! The deployment credential, in memory only (ADR-0019 §4).
//!
//! A D2 bridge holds the deployment principal's API key (injected at
//! composition, never persisted, never logged) and turns it into short-lived
//! tokens and per-command proofs:
//!
//! - **Exchange** — `POST /v0/tokens/exchange` with the API key and the
//!   `delegation_id` from the config. The `delegation_id` field is the
//!   chained exchange of ADR-0019 decision 5: once the iam lane publishes
//!   it, iam verifies the delegation belongs to the key's principal and
//!   issues the token with `on_behalf_of = X` and the delegation's fresh
//!   scopes — which is exactly what the harness owner gate checks at
//!   runtime. The field is additive: today's iam ignores unknown request
//!   fields, so this client is forward-compatible, and the renewal path is
//!   tested against a fake iam honoring the contract (the live
//!   chained-exchange proof lands with the iam lane, not before). The
//!   daemon's *initial* exchange rides the bounded boot retry
//!   ([`TokenManager::boot_with_retry`]): transient unavailability (iam
//!   unreachable, or 429/5xx — the shape of a stack still starting) is
//!   retried, a deterministic refusal fails at once.
//! - **Renewal at half-life** — a [`TokenManager`] re-exchanges when half
//!   the token's lifetime has elapsed, keeping the old token until the new
//!   one is in hand. A revoked delegation denies the next exchange, so
//!   renewal dies with the delegation and the bridge's commands start
//!   failing honestly at the proof mint.
//! - **Proof mint** — `POST /v0/command-proofs` per command: a ≤ 60 s PASETO
//!   proof bound to the exact subject and payload hash, carried as the
//!   `x-aioverload-publisher-proof` header by the events bus.
//!
//! Nothing token-shaped is ever written to disk, logs, events, JetStream or
//! artifacts: the API key and the tokens live behind [`Secret`] and plain
//! `String`s that no `Debug` impl prints, and the errors this module
//! returns never carry credential material (reqwest errors do not echo
//! authorization headers).

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aioverload_events::bus::AuthCredential;
use aioverload_events::command::{BoxFuture, ProofMinter};
use aioverload_events::subject::Subject;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Secret;

/// The exchange request: the API key plus the optional `delegation_id` of
/// the chained exchange (ADR-0019 decision 5 — honored by iam once the iam
/// lane publishes; ignored by earlier iam builds).
#[derive(Debug, Clone, Serialize)]
struct ExchangeRequest<'a> {
    /// The deployment principal's API key.
    api_key: &'a str,
    /// The delegation the issued token chains to, when the composition
    /// named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    delegation_id: Option<Uuid>,
}

/// A successful token exchange, as iam answers it.
#[derive(Debug, Clone, Deserialize)]
pub struct ExchangedToken {
    /// The opaque PASETO v4 public token.
    pub token: String,
    /// When the token expires.
    pub expires_at: DateTime<Utc>,
    /// The principal the token speaks for.
    pub principal_id: Uuid,
    /// The scopes the token grants.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// The proof mint request: bind a short-lived proof to one exact command
/// subject and one exact payload hash (ADR-0016).
#[derive(Debug, Clone, Serialize)]
struct ProofRequest<'a> {
    /// The exact command subject; becomes the `aud` claim.
    subject: &'a str,
    /// The lowercase hex sha256 of the exact payload bytes; becomes the
    /// `payload_hash` claim.
    payload_hash: &'a str,
    /// How long the proof lives, in seconds; iam clamps it to its maximum.
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
}

/// A minted command proof, as iam answers it.
#[derive(Debug, Clone, Deserialize)]
pub struct MintedProof {
    /// The opaque PASETO v4 public proof token.
    pub proof: String,
    /// When the proof expires.
    pub expires_at: DateTime<Utc>,
}

/// The iam API client of the bridge: the exchange and the proof mint, with
/// bounded timeouts. Holds no credential itself.
#[derive(Clone)]
pub struct IamClient {
    /// The HTTP client, built with short timeouts: a hung iam fails fast
    /// instead of stalling the relay.
    http: reqwest::Client,
    /// The iam API base URL.
    base: reqwest::Url,
}

/// Why one exchange attempt failed. The boot retry
/// ([`TokenManager::boot_with_retry`]) retries the transient variants only:
/// a deterministic refusal (a wrong key, a revoked delegation) or an
/// unparsable answer is never retried.
#[derive(Debug)]
enum ExchangeError {
    /// iam could not be reached (connect failure, timeout, transport).
    Unreachable(String),
    /// iam answered with a transient status — 429 or 5xx, the shape of a
    /// stack still starting (a proxy before iam, a migrating database).
    Transient(String),
    /// iam answered with any other refusal, or the answer did not parse.
    Deterministic(String),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExchangeError::Unreachable(detail) => {
                write!(f, "the token exchange could not reach iam: {detail}")
            }
            ExchangeError::Transient(message) | ExchangeError::Deterministic(message) => {
                f.write_str(message)
            }
        }
    }
}

impl fmt::Debug for IamClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IamClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl IamClient {
    /// Builds the client for an iam API at `iam_url`.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamClient { http, base })
    }

    /// Exchanges the API key for a token, naming the delegation the token
    /// must chain to (the chained exchange, ADR-0019 decision 5).
    ///
    /// # Errors
    ///
    /// Returns an error when iam refuses (a wrong key, a revoked or foreign
    /// delegation) or cannot be reached. The error never carries the key.
    pub async fn exchange(
        &self,
        api_key: &str,
        delegation_id: Option<Uuid>,
    ) -> SharedResult<ExchangedToken> {
        self.exchange_once(api_key, delegation_id)
            .await
            .map_err(|e| e.to_string().into())
    }

    /// One exchange attempt, the failure classified for the boot retry:
    /// transport failures are [`ExchangeError::Unreachable`] and 429/5xx
    /// answers [`ExchangeError::Transient`] (both retried at boot — the
    /// shape of a stack still starting), every other refusal and unparsable
    /// answers [`ExchangeError::Deterministic`]. The messages are exactly
    /// the public [`IamClient::exchange`] ones and never carry the key.
    async fn exchange_once(
        &self,
        api_key: &str,
        delegation_id: Option<Uuid>,
    ) -> Result<ExchangedToken, ExchangeError> {
        let url = self.base.join("v0/tokens/exchange").map_err(|e| {
            ExchangeError::Deterministic(format!("the iam exchange URL does not build: {e}"))
        })?;
        let response = self
            .http
            .post(url)
            .json(&ExchangeRequest {
                api_key,
                delegation_id,
            })
            .send()
            .await
            .map_err(|e| ExchangeError::Unreachable(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let message = format!("the token exchange was refused ({status})");
            return Err(
                if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                    ExchangeError::Transient(message)
                } else {
                    ExchangeError::Deterministic(message)
                },
            );
        }
        response.json::<ExchangedToken>().await.map_err(|e| {
            ExchangeError::Deterministic(format!("the token exchange answer does not parse: {e}"))
        })
    }

    /// Mints one command proof with the current token. The proof is a
    /// credential until expiry: it is returned, never logged or persisted.
    ///
    /// # Errors
    ///
    /// Returns an error when iam refuses (an expired token, a dead
    /// delegation) or cannot be reached. The error never carries the token
    /// or the proof.
    pub async fn mint_proof(
        &self,
        token: &str,
        subject: &str,
        payload_hash: &str,
        ttl_seconds: Option<u64>,
    ) -> SharedResult<MintedProof> {
        let url = self
            .base
            .join("v0/command-proofs")
            .map_err(|e| format!("the iam command-proofs URL does not build: {e}"))?;
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&ProofRequest {
                subject,
                payload_hash,
                ttl_seconds,
            })
            .send()
            .await
            .map_err(|e| format!("the proof mint could not reach iam: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("the proof mint was refused ({status})").into());
        }
        response
            .json::<MintedProof>()
            .await
            .map_err(|e| format!("the proof mint answer does not parse: {e}").into())
    }

    /// Renews the deployment's bus credential through iam's **public**
    /// possession-proof route (ADR-0021 §4): the current JWT plus the
    /// stable-seed signature authenticate — no bearer, so a D1 bridge (which
    /// holds no IAM API key) renews exactly like a D2 one. An
    /// expired-but-unrevoked JWT may renew; revocation is the cut.
    ///
    /// # Errors
    ///
    /// Returns an error when iam refuses (a revoked credential, a stale or
    /// invalid proof) or cannot be reached. The error never carries the JWT,
    /// the seed or the signature.
    pub async fn renew_deployment_credential(
        &self,
        deployment_id: Uuid,
        jwt: &str,
        timestamp: i64,
        signature: &str,
    ) -> SharedResult<RenewedBusCredential> {
        let url = self
            .base
            .join(&format!("v0/deployment-credentials/{deployment_id}/renew"))
            .map_err(|e| format!("the iam renewal URL does not build: {e}"))?;
        let response = self
            .http
            .post(url)
            .json(&RenewBusRequest {
                jwt,
                timestamp,
                signature,
            })
            .send()
            .await
            .map_err(|e| format!("the credential renewal could not reach iam: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("the credential renewal was refused ({status})").into());
        }
        response
            .json::<RenewedBusCredential>()
            .await
            .map_err(|e| format!("the credential renewal answer does not parse: {e}").into())
    }
}

/// The current token and when it was issued — the renewal schedule is
/// derived from the pair, never from a configured TTL.
#[derive(Clone)]
struct CurrentToken {
    /// The opaque token.
    token: String,
    /// When the token was issued (the exchange's answer time).
    issued_at: DateTime<Utc>,
    /// When the token expires.
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for CurrentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentToken")
            .field("token", &"***")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The D2 deployment credential in memory: the API key, the current token,
/// and the renewal loop that re-exchanges at half-life (ADR-0019 §4). The
/// `ProofMinter` port of the events bus is implemented over the current
/// token, so every relayed harness command carries a fresh ≤ 60 s proof.
pub struct TokenManager {
    /// The iam client.
    client: IamClient,
    /// The deployment principal's API key — memory only, never printed.
    api_key: Secret,
    /// The delegation the chained exchange names.
    delegation_id: Uuid,
    /// The current token.
    current: RwLock<CurrentToken>,
}

impl fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenManager")
            .field("client", &self.client)
            .field("api_key", &"***")
            .field("delegation_id", &self.delegation_id)
            .field(
                "current",
                &self
                    .current
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .expires_at,
            )
            .finish()
    }
}

impl TokenManager {
    /// Performs the initial exchange and returns the manager. The token
    /// chains to `delegation_id`, so its proofs carry `on_behalf_of = X`
    /// once the iam lane publishes the chained exchange.
    ///
    /// One attempt, fail-fast — the daemon boots through
    /// [`TokenManager::boot_with_retry`] instead.
    ///
    /// # Errors
    ///
    /// Returns an error when the initial exchange fails — the bridge fails
    /// fast at boot rather than serving with a dead credential.
    pub async fn boot(
        client: IamClient,
        api_key: Secret,
        delegation_id: Uuid,
    ) -> SharedResult<Arc<Self>> {
        Self::boot_with_retry(client, api_key, delegation_id, 0, Duration::ZERO).await
    }

    /// Like [`TokenManager::boot`], but the initial exchange waits through
    /// transient iam unavailability: while iam cannot be reached — or
    /// answers a transient status (429, 5xx — the shape of a stack still
    /// starting) — the exchange is retried, `retry_delay` apart, `retries`
    /// times. The bridge may boot before iam is wired, the same bounded boot
    /// budget as the initial NATS connection. A deterministic refusal (a
    /// wrong key, a revoked or foreign delegation, an unparsable answer) is
    /// never retried: it fails at once. The renewal semantics are untouched
    /// — this bounds only the boot. Worst case the boot waits
    /// `retries × (retry_delay + one attempt)`; with the daemon's defaults
    /// (30 × (1 s + the 5 s iam timeout)) that is under three and a half
    /// minutes.
    ///
    /// # Errors
    ///
    /// Returns an error immediately when the policy is invalid (a zero
    /// `retry_delay` with `retries > 0`), when the exchange is refused
    /// deterministically, or when iam stays unreachable past the retry
    /// budget (the error names it). The error never carries the key.
    pub async fn boot_with_retry(
        client: IamClient,
        api_key: Secret,
        delegation_id: Uuid,
        retries: u32,
        retry_delay: Duration,
    ) -> SharedResult<Arc<Self>> {
        if retries > 0 && retry_delay.is_zero() {
            return Err("the boot retry needs a non-zero delay between attempts".into());
        }
        let mut attempts_left = retries;
        let exchanged = loop {
            match client
                .exchange_once(api_key.expose(), Some(delegation_id))
                .await
            {
                Ok(exchanged) => break exchanged,
                Err(error @ ExchangeError::Deterministic(_)) => {
                    return Err(error.to_string().into());
                }
                Err(error) => {
                    if attempts_left == 0 {
                        return Err(if retries > 0 {
                            format!(
                                "the initial token exchange failed after {retries} retries: {error}"
                            )
                            .into()
                        } else {
                            error.to_string().into()
                        });
                    }
                    attempts_left -= 1;
                    tracing::warn!(
                        error = %error,
                        attempts_left,
                        "the initial token exchange failed; retrying"
                    );
                    tokio::time::sleep(retry_delay).await;
                }
            }
        };
        tracing::info!(
            principal = %exchanged.principal_id,
            expires_at = %exchanged.expires_at,
            "the deployment credential exchanged its first token"
        );
        Ok(Arc::new(TokenManager {
            client,
            api_key,
            delegation_id,
            current: RwLock::new(CurrentToken {
                token: exchanged.token,
                issued_at: Utc::now(),
                expires_at: exchanged.expires_at,
            }),
        }))
    }

    /// The current token, for the proof mint.
    fn token(&self) -> String {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .token
            .clone()
    }

    /// When the current token expires.
    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .expires_at
    }

    /// When the renewal loop re-exchanges: half the current token's
    /// lifetime, from its issue.
    fn renewal_at(&self) -> DateTime<Utc> {
        let current = self
            .current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifetime = current.expires_at - current.issued_at;
        current.issued_at + lifetime / 2
    }

    /// Spawns the renewal loop: sleep until half-life, re-exchange, repeat.
    /// A failed renewal keeps the old token and retries after a bounded
    /// backoff; once the token expires without a renewal, proof mints fail
    /// honestly (a revoked delegation is exactly this path — ADR-0019 §4:
    /// renewal dies with the delegation). The loop ends when the manager is
    /// dropped (the task holds a weak reference).
    pub fn spawn_renewal(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let wait = (manager.renewal_at() - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                drop(manager);
                tokio::time::sleep(wait).await;
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                match manager
                    .client
                    .exchange(manager.api_key.expose(), Some(manager.delegation_id))
                    .await
                {
                    Ok(exchanged) => {
                        tracing::info!(
                            expires_at = %exchanged.expires_at,
                            "the deployment credential renewed its token"
                        );
                        *manager
                            .current
                            .write()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = CurrentToken {
                            token: exchanged.token,
                            issued_at: Utc::now(),
                            expires_at: exchanged.expires_at,
                        };
                    }
                    Err(error) => {
                        let retry = (manager
                            .current
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .expires_at
                            - Utc::now())
                        .to_std()
                        .unwrap_or(Duration::ZERO);
                        let retry = (retry / 4).max(Duration::from_secs(1));
                        tracing::warn!(
                            error = %error,
                            retry_in = ?retry,
                            "the token renewal failed; the current token stands until it expires"
                        );
                        tokio::time::sleep(retry).await;
                    }
                }
            }
        })
    }
}

impl ProofMinter for TokenManager {
    /// Mints the per-command proof with the current token: the events bus
    /// hands the exact subject and payload hash, iam binds the proof to
    /// them for at most sixty seconds.
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let minted = self
                .client
                .mint_proof(&self.token(), &subject.to_string(), payload_hash, None)
                .await?;
            Ok(minted.proof)
        })
    }
}

/// A renewed bus credential, as iam's public renewal route answers it.
#[derive(Debug, Clone, Deserialize)]
pub struct RenewedBusCredential {
    /// The fresh account-signed user JWT.
    pub jwt: String,
    /// When the fresh JWT expires.
    pub expires_at: DateTime<Utc>,
    /// The stable user nkey public key — unchanged across renewals.
    pub user_public_key: String,
}

/// The renewal request of the public possession-proof route (ADR-0021 §4).
#[derive(Debug, Clone, Serialize)]
struct RenewBusRequest<'a> {
    /// The current user JWT (expired is fine — revocation is the cut).
    jwt: &'a str,
    /// The caller's unix timestamp, within the server's accepted skew.
    timestamp: i64,
    /// The base64url stable-seed signature over the domain-separated
    /// deployment id and timestamp.
    signature: &'a str,
}

/// The current bus credential's schedule — the JWT itself lives in the
/// events [`AuthCredential`] slot and in this struct's `jwt` for the next
/// renewal's presentation; neither is ever printed.
#[derive(Clone)]
struct CurrentBusCredential {
    /// The current user JWT, presented at the next renewal.
    jwt: String,
    /// When the current JWT was issued (the renewal's answer time).
    issued_at: DateTime<Utc>,
    /// When the current JWT expires.
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for CurrentBusCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentBusCredential")
            .field("jwt", &"***")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The deployment's bus credential in memory (ADR-0021): the account-signed
/// user JWT and its stable seed ride the events crate's shared
/// [`AuthCredential`] slot, so the bus's auth callback reads the current
/// material on every connect attempt — a client dropped at JWT expiry
/// recovers on its own once the slot holds a fresh JWT, with no rebuild and
/// nothing on disk. The renewal loop re-mints at half-life through iam's
/// **public** possession-proof route: the current JWT plus a stable-seed
/// signature authenticate, so a D1 bridge still holds no IAM API key. The
/// D2 harness-proof credential ([`TokenManager`]) is a separate instrument,
/// unchanged.
pub struct BusCredentialManager {
    /// The iam client.
    client: IamClient,
    /// The deployment the credential belongs to.
    deployment_id: Uuid,
    /// The shared in-memory credential the bus authenticates with.
    credential: AuthCredential,
    /// The stable user nkey seed — signs nonces and renewal proofs.
    seed: Secret,
    /// The current JWT and its schedule.
    current: RwLock<CurrentBusCredential>,
}

impl fmt::Debug for BusCredentialManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusCredentialManager")
            .field("client", &self.client)
            .field("deployment_id", &self.deployment_id)
            .field("credential", &self.credential)
            .field("seed", &"***")
            .field(
                "current",
                &self
                    .current
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            )
            .finish()
    }
}

impl BusCredentialManager {
    /// Builds the manager over the injected material: the shared credential
    /// slot the bus already authenticates with, the stable seed, the initial
    /// JWT (presented at the first renewal) and its expiry (the renewal
    /// schedule derives from it).
    #[must_use]
    pub fn new(
        client: IamClient,
        deployment_id: Uuid,
        credential: AuthCredential,
        seed: Secret,
        initial_jwt: &str,
        expires_at: DateTime<Utc>,
    ) -> Arc<Self> {
        Arc::new(BusCredentialManager {
            client,
            deployment_id,
            credential,
            seed,
            current: RwLock::new(CurrentBusCredential {
                jwt: initial_jwt.to_string(),
                issued_at: Utc::now(),
                expires_at,
            }),
        })
    }

    /// When the current JWT expires.
    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .expires_at
    }

    /// When the renewal loop re-mints: half the current JWT's lifetime,
    /// from its issue.
    fn renewal_at(&self) -> DateTime<Utc> {
        let current = self
            .current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifetime = current.expires_at - current.issued_at;
        current.issued_at + lifetime / 2
    }

    /// One renewal: sign the possession proof with the stable seed, present
    /// the current JWT, and on success swap the fresh JWT into the shared
    /// slot — the same bus credential, updated in memory. The seed never
    /// travels; the fresh JWT replaces the old one in the slot only.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof cannot be built or iam refuses or is
    /// unreachable — the current JWT stands until it expires, and the loop
    /// retries after a bounded backoff. The error never carries the JWT or
    /// the seed.
    pub async fn renew_once(&self) -> SharedResult<()> {
        let jwt = self
            .current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .jwt
            .clone();
        let timestamp = Utc::now().timestamp();
        let signature = aioverload_iam::nats_creds::sign_renewal_proof(
            self.seed.expose(),
            self.deployment_id,
            timestamp,
        )?;
        let renewed = self
            .client
            .renew_deployment_credential(self.deployment_id, &jwt, timestamp, &signature)
            .await?;
        self.credential
            .update(renewed.jwt.clone(), self.seed.expose().to_string());
        *self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = CurrentBusCredential {
            jwt: renewed.jwt,
            issued_at: Utc::now(),
            expires_at: renewed.expires_at,
        };
        Ok(())
    }

    /// Spawns the renewal loop: sleep until half-life, re-mint, repeat. A
    /// failed renewal keeps the current JWT and retries after a bounded
    /// backoff; a revoked credential never renews again — the transport cut
    /// is the server's (ADR-0021 §7), the loop's refusals are logged and
    /// retried until the process ends. The loop ends when the manager is
    /// dropped (the task holds a weak reference).
    pub fn spawn_renewal(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let wait = (manager.renewal_at() - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO);
                drop(manager);
                tokio::time::sleep(wait).await;
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                match manager.renew_once().await {
                    Ok(()) => {
                        tracing::info!(
                            expires_at = %manager.expires_at(),
                            "the bus credential renewed its user JWT"
                        );
                    }
                    Err(error) => {
                        let retry = (manager.expires_at() - Utc::now())
                            .to_std()
                            .unwrap_or(Duration::ZERO);
                        let retry = (retry / 4).max(Duration::from_secs(1));
                        tracing::warn!(
                            error = %error,
                            retry_in = ?retry,
                            "the bus credential renewal failed; the current JWT stands until it expires"
                        );
                        tokio::time::sleep(retry).await;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The token manager's Debug never prints the API key or the token.
    #[test]
    fn the_token_manager_debug_redacts_everything() {
        let manager = TokenManager {
            client: IamClient::new(
                "http://127.0.0.1:8080",
                Duration::from_millis(100),
                Duration::from_millis(100),
            )
            .expect("the client builds"),
            api_key: Secret::new("aio_01933b7e_supersecret"),
            delegation_id: Uuid::now_v7(),
            current: RwLock::new(CurrentToken {
                token: "v4.public.supersecrettoken".to_string(),
                issued_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::minutes(15),
            }),
        };
        let rendered = format!("{manager:?}");
        assert!(
            !rendered.contains("aio_01933b7e_supersecret"),
            "the API key leaks: {rendered}"
        );
        assert!(
            !rendered.contains("v4.public.supersecrettoken"),
            "the token leaks: {rendered}"
        );
        assert!(rendered.contains("***"), "the redaction marker shows");
    }

    /// The renewal schedule is half the token's lifetime from its issue.
    #[test]
    fn renewal_happens_at_half_life() {
        let issued = Utc::now();
        let manager = TokenManager {
            client: IamClient::new(
                "http://127.0.0.1:8080",
                Duration::from_millis(100),
                Duration::from_millis(100),
            )
            .expect("the client builds"),
            api_key: Secret::new("key"),
            delegation_id: Uuid::now_v7(),
            current: RwLock::new(CurrentToken {
                token: "token".to_string(),
                issued_at: issued,
                expires_at: issued + chrono::Duration::minutes(10),
            }),
        };
        let renewal = manager.renewal_at();
        let expected = issued + chrono::Duration::minutes(5);
        assert!(
            (renewal - expected).num_seconds().abs() <= 1,
            "the renewal lands at half-life: {renewal} vs {expected}"
        );
    }
}
