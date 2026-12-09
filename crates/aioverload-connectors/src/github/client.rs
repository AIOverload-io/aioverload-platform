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
use futures::StreamExt;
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
/// Cloning shares the token cache (the single-flight holds across clones).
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

impl Clone for GithubClient {
    fn clone(&self) -> Self {
        GithubClient {
            api_base: self.api_base.clone(),
            app_id: self.app_id.clone(),
            private_key: self.private_key.clone(),
            http: self.http.clone(),
            tokens: self.tokens.clone(),
        }
    }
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

    /// Resolves a branch to its exact commit SHA
    /// (`GET /repos/{repository}/git/ref/heads/{branch}`) — the snapshot's
    /// base (ADR-0026 §3).
    pub async fn branch_head(
        &self,
        installation_id: u64,
        repository: &str,
        branch: &str,
    ) -> Result<String, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.get(format!(
                        "{}/repos/{repository}/git/ref/heads/{branch}",
                        self.api_base
                    ))
                },
                "the branch resolution",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the branch resolution").await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the branch-resolution response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        body["object"]["sha"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                GithubCallError::Deterministic(
                    "the branch-resolution response carried no commit sha".to_string(),
                )
            })
    }

    /// Downloads the repository archive at one commit
    /// (`GET /repos/{repository}/tarball/{sha}`), following GitHub's
    /// redirect to codeload. reqwest's default redirect policy strips the
    /// `Authorization` header when the host changes and codeload's signed
    /// URL carries the authorization (ADR-0026 §3) — the installation token
    /// never leaves the API host. The body is streamed under `cap` bytes
    /// (the compressed bound); over it the download stops and fails
    /// deterministically.
    pub async fn download_tarball(
        &self,
        installation_id: u64,
        repository: &str,
        sha: &str,
        cap: usize,
    ) -> Result<Vec<u8>, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.get(format!(
                        "{}/repos/{repository}/tarball/{sha}",
                        self.api_base
                    ))
                },
                "the tarball download",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the tarball download").await);
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| GithubCallError::Transient {
                cause: format!("the tarball download failed mid-stream: {e}"),
                retry_after: None,
                reset: None,
            })?;
            if body.len() + chunk.len() > cap {
                return Err(GithubCallError::Deterministic(format!(
                    "the tarball of `{repository}` at {sha} exceeds the {cap}-byte compressed bound"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Reads one commit (`GET /repos/{repository}/git/commits/{sha}`): its
    /// tree and its committer date — the publish's base (ADR-0026 §3). The
    /// date pins the created commit's author/committer dates, so a
    /// re-executed publish recomputes the identical commit SHA and the
    /// ref adoption compares equal.
    pub async fn get_commit(
        &self,
        installation_id: u64,
        repository: &str,
        sha: &str,
    ) -> Result<CommitInfo, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.get(format!(
                        "{}/repos/{repository}/git/commits/{sha}",
                        self.api_base
                    ))
                },
                "the base-commit read",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the base-commit read").await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the base-commit response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        let tree_sha = body["tree"]["sha"].as_str().ok_or_else(|| {
            GithubCallError::Deterministic(
                "the base-commit response carried no tree sha".to_string(),
            )
        })?;
        let committer_date = body["committer"]["date"].as_str().ok_or_else(|| {
            GithubCallError::Deterministic(
                "the base-commit response carried no committer date".to_string(),
            )
        })?;
        Ok(CommitInfo {
            tree_sha: tree_sha.to_string(),
            committer_date: committer_date.to_string(),
        })
    }

    /// Creates one tree over the base tree
    /// (`POST /repos/{repository}/git/trees`): changed and added files as
    /// inline-content entries, deletions as `sha: null` entries — one call,
    /// no per-file blob calls (ADR-0026 §3). An EMPTY change-set makes no
    /// vendor call at all: the real API rejects an empty `tree` array with
    /// a 422, and the base tree already is the answer — the deterministic
    /// commit that follows parents the identical content.
    pub async fn create_tree(
        &self,
        installation_id: u64,
        repository: &str,
        base_tree: &str,
        changes: &[TreeChange],
    ) -> Result<String, GithubCallError> {
        if changes.is_empty() {
            return Ok(base_tree.to_string());
        }
        let entries: Vec<serde_json::Value> = changes
            .iter()
            .map(|change| match change {
                TreeChange::Upsert { path, content } => serde_json::json!({
                    "path": path,
                    "mode": "100644",
                    "type": "blob",
                    "content": content,
                }),
                TreeChange::Delete { path } => serde_json::json!({
                    "path": path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": null,
                }),
            })
            .collect();
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.post(format!("{}/repos/{repository}/git/trees", self.api_base))
                        .json(&serde_json::json!({ "base_tree": base_tree, "tree": entries }))
                },
                "the tree create",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the tree create").await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the tree-create response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        body["sha"].as_str().map(str::to_string).ok_or_else(|| {
            GithubCallError::Deterministic("the tree-create response carried no sha".to_string())
        })
    }

    /// Creates one commit (`POST /repos/{repository}/git/commits`) with the
    /// author and committer pinned to `identity` at `date`: the commit SHA
    /// is then a pure function of (tree, parents, message, identity, date),
    /// so a re-executed publish recomputes the identical SHA — the ref
    /// adoption's comparison (ADR-0026 §5) holds against the real API.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_commit(
        &self,
        installation_id: u64,
        repository: &str,
        message: &str,
        tree: &str,
        parent: &str,
        identity: &CommitIdentity,
        date: &str,
    ) -> Result<String, GithubCallError> {
        let person = serde_json::json!({
            "name": identity.name,
            "email": identity.email,
            "date": date,
        });
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.post(format!("{}/repos/{repository}/git/commits", self.api_base))
                        .json(&serde_json::json!({
                            "message": message,
                            "tree": tree,
                            "parents": [parent],
                            "author": person,
                            "committer": person,
                        }))
                },
                "the commit create",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the commit create").await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the commit-create response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        body["sha"].as_str().map(str::to_string).ok_or_else(|| {
            GithubCallError::Deterministic("the commit-create response carried no sha".to_string())
        })
    }

    /// Creates one ref (`POST /repos/{repository}/git/refs`). A 422 naming
    /// an existing reference is not an error but the crash-healing signal
    /// of ADR-0026 §5: the caller reads the existing ref and adopts it when
    /// it points at the same commit — never an update-ref, never a force.
    pub async fn create_ref(
        &self,
        installation_id: u64,
        repository: &str,
        ref_name: &str,
        sha: &str,
    ) -> Result<RefCreation, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.post(format!("{}/repos/{repository}/git/refs", self.api_base))
                        .json(&serde_json::json!({ "ref": ref_name, "sha": sha }))
                },
                "the ref create",
            )
            .await?;
        let status = response.status();
        if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            let body = response.text().await.unwrap_or_default();
            if body.contains("already exists") {
                return Ok(RefCreation::AlreadyExists);
            }
            return Err(GithubCallError::Deterministic(format!(
                "the ref create failed deterministically: 422 {}",
                excerpt(&body)
            )));
        }
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the ref create").await);
        }
        Ok(RefCreation::Created)
    }

    /// Reads one ref (`GET /repos/{repository}/git/ref/{ref_name}`) — the
    /// adoption read after a ref-create conflict (ADR-0026 §5). `None` when
    /// the ref does not exist.
    pub async fn get_ref(
        &self,
        installation_id: u64,
        repository: &str,
        ref_name: &str,
    ) -> Result<Option<String>, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.get(format!(
                        "{}/repos/{repository}/git/ref/{ref_name}",
                        self.api_base
                    ))
                },
                "the ref read",
            )
            .await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the ref read").await);
        }
        let body: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the ref-read response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        body["object"]["sha"]
            .as_str()
            .map(|sha| Some(sha.to_string()))
            .ok_or_else(|| {
                GithubCallError::Deterministic("the ref-read response carried no sha".to_string())
            })
    }

    /// Searches the open pull requests by head branch
    /// (`GET /repos/{repository}/pulls?head={owner}:{branch}&state=open`) —
    /// the adoption search of ADR-0026 §5: a re-execution adopts the pull
    /// request its crashed twin created, never a second one.
    pub async fn find_open_pr(
        &self,
        installation_id: u64,
        repository: &str,
        head: &str,
    ) -> Result<Option<PullRequest>, GithubCallError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.get(format!("{}/repos/{repository}/pulls", self.api_base))
                        .query(&[("head", head), ("state", "open")])
                },
                "the pull-request search",
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status, response.headers(), "the pull-request search").await);
        }
        let body: Vec<serde_json::Value> =
            response
                .json()
                .await
                .map_err(|e| GithubCallError::Transient {
                    cause: format!("the pull-request search response did not parse: {e}"),
                    retry_after: None,
                    reset: None,
                })?;
        match body.first() {
            Some(pr) => Ok(Some(PullRequest {
                number: pr["number"].as_u64().ok_or_else(|| {
                    GithubCallError::Deterministic(
                        "the pull-request search carried no number".to_string(),
                    )
                })?,
                html_url: pr["html_url"].as_str().map(str::to_string),
            })),
            None => Ok(None),
        }
    }

    /// Creates one pull request (`POST /repos/{repository}/pulls`). A 422
    /// is returned as [`PrCreateError::Conflict`] — not yet an error: the
    /// caller re-runs the adoption search once (a just-created pull request
    /// can hide from the list read), then fails deterministically only when
    /// the search still finds nothing (ADR-0026 §5's recorded residual).
    pub async fn create_pr(
        &self,
        installation_id: u64,
        repository: &str,
        title: &str,
        head: &str,
        base: &str,
        body: &str,
    ) -> Result<PullRequest, PrCreateError> {
        let response = self
            .authed(
                installation_id,
                |http| {
                    http.post(format!("{}/repos/{repository}/pulls", self.api_base))
                        .json(&serde_json::json!({
                            "title": title,
                            "head": head,
                            "base": base,
                            "body": body,
                        }))
                },
                "the pull-request create",
            )
            .await
            .map_err(PrCreateError::Call)?;
        let status = response.status();
        if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            return Err(PrCreateError::Conflict);
        }
        if !status.is_success() {
            return Err(PrCreateError::Call(
                classify(status, response.headers(), "the pull-request create").await,
            ));
        }
        let created: serde_json::Value = response.json().await.map_err(|e| {
            PrCreateError::Call(GithubCallError::Transient {
                cause: format!("the pull-request-create response did not parse: {e}"),
                retry_after: None,
                reset: None,
            })
        })?;
        Ok(PullRequest {
            number: created["number"].as_u64().ok_or_else(|| {
                PrCreateError::Call(GithubCallError::Deterministic(
                    "the created pull request carried no number".to_string(),
                ))
            })?,
            html_url: created["html_url"].as_str().map(str::to_string),
        })
    }
}

/// A base commit as the publish reads it (ADR-0026 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitInfo {
    /// The commit's tree SHA.
    pub tree_sha: String,
    /// The commit's committer date (RFC 3339) — pins the created commit's
    /// dates so its SHA is deterministic.
    pub committer_date: String,
}

/// One change of the publish's tree call (ADR-0026 §3): an upsert with
/// inline content, or a deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeChange {
    /// A changed or added file, its full text content inline.
    Upsert {
        /// The repository-relative path.
        path: String,
        /// The full new content.
        content: String,
    },
    /// A deleted path (`sha: null` in the API).
    Delete {
        /// The repository-relative path.
        path: String,
    },
}

/// The fixed author/committer identity of a published commit: a constant,
/// so the commit SHA stays a pure function of the change (ADR-0026 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitIdentity {
    /// The author/committer name.
    pub name: &'static str,
    /// The author/committer email.
    pub email: &'static str,
}

/// The outcome of a ref create (ADR-0026 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefCreation {
    /// The ref was created.
    Created,
    /// The ref already exists — the caller reads and adopts it.
    AlreadyExists,
}

/// A pull request as the publish records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    /// The pull-request number.
    pub number: u64,
    /// The pull-request URL, when GitHub returned one.
    pub html_url: Option<String>,
}

/// The pull-request create's failure (ADR-0026 §5): a 422 conflict — the
/// adoption search re-runs once before it becomes a deterministic error —
/// or any other classified call failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrCreateError {
    /// The create was refused with a 422 (a pull request may already
    /// exist).
    Conflict,
    /// The call itself failed.
    Call(GithubCallError),
}

impl std::fmt::Display for PrCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrCreateError::Conflict => write!(f, "the pull-request create was refused (422)"),
            PrCreateError::Call(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PrCreateError {}

/// A short, single-line excerpt of an error body for a deterministic
/// message — never the whole payload.
fn excerpt(body: &str) -> String {
    let line: String = body.chars().take(200).collect();
    line.split_whitespace().collect::<Vec<_>>().join(" ")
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
