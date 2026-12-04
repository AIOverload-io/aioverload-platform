//! The GitHub App API client (ADR-0022 §2, §7): reqwest only — no GitHub
//! SDK, no PAT. An RS256 App JWT (`iat` 60 s in the past, `exp` ≤ 10
//! minutes, `iss` = the App's client id) mints an installation access token
//! via `POST /app/installations/{id}/access_tokens`; the token expires after
//! 1 hour, is cached in memory with a 5-minute re-mint margin
//! (single-flight), and is never persisted or logged. JWT signing uses
//! `jsonwebtoken` with the `rust_crypto` backend — pure-Rust RSA, so
//! neither ring nor aws-lc-rs enters the tree.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::consumer::deterministic_cause;

/// The re-mint margin of the installation-token cache: a token inside its
/// last 5 minutes is renewed before use.
const TOKEN_MARGIN: chrono::Duration = chrono::Duration::minutes(5);
/// The App JWT lifetime: 9 minutes — inside GitHub's 10-minute ceiling with
/// clock-skew safety, issued 60 s in the past.
const APP_JWT_LIFETIME: chrono::Duration = chrono::Duration::minutes(9);
/// The per-request timeout of the API client — well inside the 30 s hold.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The marker-search page size and page cap (ADR-0022 §7).
const MARKER_PAGE_SIZE: u32 = 100;
const MARKER_MAX_PAGES: u32 = 3;

/// The failure of one GitHub call, classified for the handler's hold budget
/// (ADR-0022 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubCallError {
    /// Deterministic: 403 / 404 / 410 / 422, a 401 after one re-mint, or a
    /// primary-limit reset beyond the hold — the step fails with this cause.
    Deterministic(String),
    /// Transient: 429 / 5xx / network — the handler may wait `retry_after`
    /// (at most one short wait, ≤ 5 s) within the hold, else it fails with
    /// the cause. `reset` carries the primary-limit reset time when GitHub
    /// sent one.
    Transient {
        /// Why the call failed.
        cause: String,
        /// How long GitHub asked to wait, when it said.
        retry_after: Option<Duration>,
        /// The primary-limit reset time, when GitHub sent one.
        reset: Option<DateTime<Utc>>,
    },
}

impl std::fmt::Display for GithubCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GithubCallError::Deterministic(cause) => write!(f, "{cause}"),
            GithubCallError::Transient { cause, .. } => write!(f, "{cause}"),
        }
    }
}

impl std::error::Error for GithubCallError {}

/// A created (or adopted) issue comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueComment {
    /// The comment id.
    pub id: u64,
    /// The comment's URL, when GitHub returned one.
    pub html_url: Option<String>,
}

/// The cached installation token.
struct CachedToken {
    token: String,
    expires_at: DateTime<Utc>,
}

/// The GitHub App client: one per connector, installation-keyed token cache.
pub struct GithubClient {
    /// The API base, e.g. `https://api.github.com`.
    api_base: String,
    /// The App's client id — the JWT `iss`.
    app_id: String,
    /// The App's RS256 private key (PEM) — a secret, never logged.
    private_key: String,
    /// The HTTP client.
    http: reqwest::Client,
    /// The installation-token cache; the mutex is the single-flight — one
    /// mint at a time, and a concurrent caller re-reads the fresh entry.
    tokens: Arc<tokio::sync::Mutex<HashMap<u64, CachedToken>>>,
}

impl std::fmt::Debug for GithubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the private key and the cached tokens never print
        f.debug_struct("GithubClient")
            .field("api_base", &self.api_base)
            .field("app_id", &self.app_id)
            .field("private_key", &"(redacted)")
            .finish()
    }
}

/// The App JWT claims (GitHub's documented shape).
#[derive(Serialize)]
struct AppClaims {
    /// Issued-at, 60 s in the past (clock-skew tolerance).
    iat: i64,
    /// Expiry, at most 10 minutes out.
    exp: i64,
    /// The App's client id.
    iss: String,
}

impl GithubClient {
    /// Builds the client for an API base and App credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when the HTTP client cannot be built.
    pub fn new(
        api_base: impl Into<String>,
        app_id: impl Into<String>,
        private_key: impl Into<String>,
    ) -> SharedResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent("aioverload-github-connector")
            .build()
            .map_err(|e| format!("the GitHub HTTP client failed to build: {e}"))?;
        Ok(GithubClient {
            api_base: api_base.into().trim_end_matches('/').to_string(),
            app_id: app_id.into(),
            private_key: private_key.into(),
            http,
            tokens: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        })
    }

    /// Mints the RS256 App JWT: `iat` 60 s in the past, `exp` 9 minutes out,
    /// `iss` the App's client id.
    fn app_jwt(&self) -> SharedResult<String> {
        let now = Utc::now();
        let claims = AppClaims {
            iat: (now - chrono::Duration::seconds(60)).timestamp(),
            exp: (now + APP_JWT_LIFETIME).timestamp(),
            iss: self.app_id.clone(),
        };
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(self.private_key.as_bytes())
            .map_err(|e| format!("the App private key is not a usable RSA PEM: {e}"))?;
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &claims,
            &key,
        )
        .map_err(|e| format!("the App JWT could not be signed: {e}").into())
    }

    /// The installation access token, cached with a 5-minute re-mint margin
    /// and single-flight: a concurrent mint re-reads the fresh entry. The
    /// token is never persisted or logged.
    async fn installation_token(&self, installation_id: u64) -> Result<String, GithubCallError> {
        let mut cache = self.tokens.lock().await;
        if let Some(cached) = cache.get(&installation_id)
            && cached.expires_at - TOKEN_MARGIN > Utc::now()
        {
            return Ok(cached.token.clone());
        }
        let jwt = self
            .app_jwt()
            .map_err(|e| GithubCallError::Deterministic(format!("the App JWT failed: {e}")))?;
        let response = self
            .http
            .post(format!(
                "{}/app/installations/{installation_id}/access_tokens",
                self.api_base
            ))
            .bearer_auth(jwt)
            .send()
            .await
            .map_err(|e| GithubCallError::Transient {
                cause: format!("the installation-token mint could not reach GitHub: {e}"),
                retry_after: None,
                reset: None,
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(
                status,
                response.headers(),
                &format!("the installation-token mint for installation {installation_id}"),
            )
            .await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the installation-token response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        let token = body["token"]
            .as_str()
            .ok_or_else(|| {
                GithubCallError::Deterministic(
                    "the installation-token response carried no token".to_string(),
                )
            })?
            .to_string();
        let expires_at = body["expires_at"]
            .as_str()
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            .map(|at| at.with_timezone(&Utc))
            // GitHub documents a 1-hour expiry; a missing field falls back to it
            .unwrap_or_else(|| Utc::now() + chrono::Duration::hours(1));
        cache.insert(
            installation_id,
            CachedToken {
                token: token.clone(),
                expires_at,
            },
        );
        Ok(token)
    }

    /// One authenticated API call with the installation token; a 401 drops
    /// the cached token and re-mints once, then fails deterministically.
    async fn authed(
        &self,
        installation_id: u64,
        call: impl Fn(reqwest::Client) -> reqwest::RequestBuilder,
        what: &str,
    ) -> Result<reqwest::Response, GithubCallError> {
        let token = self.installation_token(installation_id).await?;
        let response = call(self.http.clone())
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| GithubCallError::Transient {
                cause: format!("{what} could not reach GitHub: {e}"),
                retry_after: None,
                reset: None,
            })?;
        if response.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        // a 401 expires the cached token and re-mints exactly once
        self.tokens.lock().await.remove(&installation_id);
        let token = self.installation_token(installation_id).await?;
        let response = call(self.http.clone())
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| GithubCallError::Transient {
                cause: format!("{what} could not reach GitHub: {e}"),
                retry_after: None,
                reset: None,
            })?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(GithubCallError::Deterministic(format!(
                "{what} was refused (401) after a token re-mint"
            )));
        }
        Ok(response)
    }

    /// Searches the issue's comments newest-first for the effect marker:
    /// `sort=created&direction=desc`, `per_page=100`, at most 3 pages
    /// (ADR-0022 §7). Found → the existing comment's id.
    ///
    /// `shortcut: the marker search scans only the 300 newest comments, then posts
    /// anyway; a duplicate needs >300 newer comments on the same issue inside an
    /// active retry window — upgrade to full pagination or the search API if a real
    /// repository ever approaches it.`
    pub async fn find_comment_with_marker(
        &self,
        installation_id: u64,
        repository: &str,
        issue_number: u64,
        marker: &str,
    ) -> Result<Option<u64>, GithubCallError> {
        for page in 1..=MARKER_MAX_PAGES {
            let response = self
                .authed(
                    installation_id,
                    |http| {
                        http.get(format!(
                            "{}/repos/{repository}/issues/{issue_number}/comments",
                            self.api_base
                        ))
                        .query(&[
                            ("sort", "created"),
                            ("direction", "desc"),
                            ("per_page", &MARKER_PAGE_SIZE.to_string()),
                            ("page", &page.to_string()),
                        ])
                    },
                    "the comment marker search",
                )
                .await?;
            let status = response.status();
            if !status.is_success() {
                return Err(
                    classify(status, response.headers(), "the comment marker search").await,
                );
            }
            let comments: Vec<serde_json::Value> =
                response
                    .json()
                    .await
                    .map_err(|e| GithubCallError::Transient {
                        cause: format!("the comment list did not parse: {e}"),
                        retry_after: None,
                        reset: None,
                    })?;
            for comment in &comments {
                if comment["body"]
                    .as_str()
                    .is_some_and(|body| body.contains(marker))
                {
                    return Ok(comment["id"].as_u64());
                }
            }
            if (comments.len() as u32) < MARKER_PAGE_SIZE {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Creates one issue comment
    /// (`POST /repos/{repository}/issues/{issue}/comments`).
    pub async fn create_comment(
        &self,
        installation_id: u64,
        repository: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<IssueComment, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.post(format!(
                        "{}/repos/{repository}/issues/{issue_number}/comments",
                        self.api_base
                    ))
                    .json(&serde_json::json!({ "body": body }))
                },
                "the comment create",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the comment create").await);
        }
        let created: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the comment-create response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        Ok(IssueComment {
            id: created["id"].as_u64().ok_or_else(|| {
                GithubCallError::Deterministic("the created comment carried no id".to_string())
            })?,
            html_url: created["html_url"].as_str().map(str::to_string),
        })
    }
}

/// One call inside the hold with at most one short Retry-After (≤
/// `max_retry_after`): a transient failure whose wait fits the budget is
/// retried once; every other outcome is deterministic, naming the reset
/// time when GitHub sent one (ADR-0022 §7).
pub async fn with_short_retry<T, F, Fut>(
    deadline: std::time::Instant,
    max_retry_after: Duration,
    call: F,
) -> Result<T, GithubCallError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, GithubCallError>>,
{
    match call().await {
        Err(GithubCallError::Transient {
            cause,
            retry_after,
            reset,
        }) => {
            let wait = retry_after.unwrap_or(Duration::ZERO);
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if wait <= max_retry_after && wait < remaining {
                tracing::warn!(?wait, "{cause}; waiting once inside the hold");
                tokio::time::sleep(wait).await;
                match call().await {
                    Err(GithubCallError::Transient { cause, reset, .. }) => Err(
                        GithubCallError::Deterministic(deterministic_cause(&cause, reset)),
                    ),
                    other => other,
                }
            } else {
                Err(GithubCallError::Deterministic(deterministic_cause(
                    &cause, reset,
                )))
            }
        }
        other => other,
    }
}

/// Classifies a non-success status per ADR-0022 §7: 403 / 404 / 410 / 422
/// deterministic; 429 / 5xx transient with the short Retry-After when
/// GitHub sent one; a 403/429 primary-limit exhaustion carries the reset
/// time so the handler can name it.
async fn classify(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    what: &str,
) -> GithubCallError {
    let retry_after = headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .and_then(|epoch| DateTime::from_timestamp(epoch, 0));
    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|raw| raw.trim() == "0");
    match status.as_u16() {
        403 | 404 | 410 | 422 if !remaining_zero => {
            GithubCallError::Deterministic(format!("{what} failed deterministically: {status}"))
        }
        403 | 429 => {
            // rate limiting (a 403 with a zero remaining is the primary limit)
            let reset_in = reset.map(|at| (at - Utc::now()).to_std().unwrap_or(Duration::ZERO));
            GithubCallError::Transient {
                cause: format!("{what} was rate-limited: {status}"),
                retry_after: retry_after.or(reset_in),
                reset,
            }
        }
        404 | 410 | 422 => {
            GithubCallError::Deterministic(format!("{what} failed deterministically: {status}"))
        }
        401 => GithubCallError::Deterministic(format!("{what} was refused: 401")),
        _ => GithubCallError::Transient {
            cause: format!("{what} failed: {status}"),
            retry_after,
            reset,
        },
    }
}

/// Emits the boot warning when the API base is neither HTTPS nor loopback —
/// credentials would travel in cleartext.
pub fn warn_if_insecure_api_base(api_base: &str) {
    let insecure = !api_base.starts_with("https://")
        && !(api_base.starts_with("http://127.0.0.1") || api_base.starts_with("http://localhost"));
    if insecure {
        tracing::warn!(
            api_base,
            "the GitHub API base is neither HTTPS nor loopback — App credentials would travel in cleartext"
        );
    }
}
