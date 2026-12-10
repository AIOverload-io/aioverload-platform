//! The simulated GitHub of the connector acceptance (ADR-0022, ADR-0023):
//! an in-process HTTP server speaking the slice of the GitHub API the
//! connector uses — the installation-token mint with real RS256 JWT
//! verification against the test key (with claim assertions), the comment
//! list (newest-first, paginated) and the comment create, with scriptable
//! TTL, 429/`retry-after`, 403+`x-ratelimit-*`, 500 and a gate for parking
//! a POST mid-flight. Everything the connector sends is recorded so the
//! tests can count calls and prove the token arrived here — and nowhere it
//! must not be. The vendor API is the only doubled external service.
//!
//! The RSA keypair is a committed TEST-ONLY fixture (`sim_app_key.pem` /
//! `sim_app_pub.pem`), never a real credential.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_shared::SharedResult;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};

/// The test-only App private key (PEM), committed as a fixture.
pub const SIM_APP_KEY_PEM: &str = include_str!("sim_app_key.pem");
/// The test-only App public key (PEM), committed as a fixture.
pub const SIM_APP_PUBLIC_PEM: &str = include_str!("sim_app_pub.pem");
/// The App client id the sim expects as the JWT `iss`.
pub const SIM_APP_ID: &str = "aioverload-sim-app";

/// One recorded comment.
#[derive(Debug, Clone)]
pub struct SimComment {
    /// The comment id.
    pub id: u64,
    /// The body.
    pub body: String,
}

/// A one-shot scripted response for the next comment POST.
#[derive(Debug, Clone)]
pub enum Scripted {
    /// Answer this status with these headers, then fall back to normal.
    Status(u16, Vec<(String, String)>),
}

/// The sim's shared state.
pub struct SimState {
    /// The JWT verification key (the test public key).
    decoding_key: jsonwebtoken::DecodingKey,
    /// The scriptable installation-token TTL.
    pub token_ttl: Mutex<Duration>,
    /// The installations the mint accepts.
    pub installations: Mutex<Vec<u64>>,
    /// The comment store: (repository, issue) → comments, oldest first.
    comments: Mutex<HashMap<(String, u64), Vec<SimComment>>>,
    /// Every `access_tokens` call's installation id, in order.
    pub token_mints: Mutex<Vec<u64>>,
    /// Every comment POST's (repository, issue), in order.
    pub comment_posts: Mutex<Vec<(String, u64)>>,
    /// The Authorization headers the API received (the token arrived here).
    pub received_auth: Mutex<Vec<String>>,
    /// The JWT claim assertions failures, if any.
    pub jwt_failures: Mutex<Vec<String>>,
    /// The one-shot scripted response of the next comment POST.
    scripted: Mutex<Option<Scripted>>,
    /// When set, the next comment POST parks on this notify.
    gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// The next comment id.
    next_comment_id: Mutex<u64>,
    /// The next token sequence.
    next_token: Mutex<u64>,
    /// The git-data model of the ADR-0026 endpoints: repository → repo.
    repos: Mutex<HashMap<String, SimRepo>>,
    /// The codeload leg's base URL (a second listener — the redirect target).
    codeload_base: Mutex<String>,
    /// Every git-data call, in order (`"POST /repos/octo/platform/git/trees"`).
    pub git_calls: Mutex<Vec<String>>,
    /// Every tarball request's (repository, sha).
    pub tarball_requests: Mutex<Vec<(String, String)>>,
    /// The Authorization headers the CODELOAD leg received — the token must
    /// never cross to the redirect target (ADR-0026 §3), so this stays empty.
    pub codeload_auth: Mutex<Vec<String>>,
    /// Every pull-request create attempt's head, in order (the F5/F6 timing
    /// signal).
    pub pr_create_attempts: Mutex<Vec<String>>,
    /// When set, the next codeload response parks on this notify.
    tarball_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When set, the next ref create parks AFTER recording (the crash
    /// between the effect and the response).
    ref_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When set, the next pull-request create parks on this notify; the
    /// bool records the pull request on release (F6) or fails without
    /// recording (F5).
    pr_create_gate: Mutex<Option<(Arc<tokio::sync::Notify>, bool)>>,
    /// The one-shot scripted response of the next pull-request create.
    scripted_pr_create: Mutex<Option<Scripted>>,
    /// When set, the next pull-request search answers empty even when a
    /// matching pull request exists (the read-after-write inconsistency of
    /// ADR-0026 §5).
    search_miss_once: Mutex<bool>,
    /// When set, the codeload leg serves these bytes instead of the
    /// generated archive (the over-cap proofs).
    tarball_override: Mutex<Option<Vec<u8>>>,
}

/// One commit of the sim's git-data model: the tree as a full file map, so
/// the tarball and the tree application share one source of truth.
#[derive(Debug, Clone)]
pub struct SimCommit {
    /// The deterministic commit sha.
    pub sha: String,
    /// The tree sha.
    pub tree_sha: String,
    /// The parent shas.
    pub parents: Vec<String>,
    /// The commit message.
    pub message: String,
    /// The author line (`name <email>`).
    pub author: String,
    /// The committer date (RFC 3339).
    pub date: String,
    /// The full tree content.
    pub files: std::collections::BTreeMap<String, Vec<u8>>,
}

/// One pull request of the sim's git-data model.
#[derive(Debug, Clone)]
pub struct SimPr {
    /// The number.
    pub number: u64,
    /// The head branch.
    pub head: String,
    /// The base branch.
    pub base: String,
    /// The title.
    pub title: String,
    /// The body.
    pub body: String,
    /// The URL.
    pub html_url: String,
}

/// One repository of the sim's git-data model.
#[derive(Debug, Default)]
pub struct SimRepo {
    /// The refs, keyed by their path after `refs/` (`heads/main`,
    /// `heads/aioverload/change-<seid>`), to the commit sha.
    pub refs: HashMap<String, String>,
    /// The commits, by sha.
    pub commits: HashMap<String, SimCommit>,
    /// The trees, by sha, as full file maps.
    pub trees: HashMap<String, std::collections::BTreeMap<String, Vec<u8>>>,
    /// The pull requests.
    pub prs: Vec<SimPr>,
    /// The next pull-request number.
    pub next_pr_number: u64,
}

/// The deterministic sha of a file map — content-addressed, like git.
fn hash_files(files: &std::collections::BTreeMap<String, Vec<u8>>) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for (path, content) in files {
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(content);
        hasher.update([0]);
    }
    hex_lower(&hasher.finalize())
}

/// The deterministic sha of a commit — a pure function of its fields, so a
/// re-executed publish recomputes the identical sha (the ref adoption's
/// comparison, ADR-0026 §5).
fn hash_commit(
    tree: &str,
    parents: &[String],
    message: &str,
    author: &str,
    committer: &str,
    date: &str,
) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for part in [tree, &parents.join(" "), message, author, committer, date] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hex_lower(&hasher.finalize())
}

/// Lowercase hex of a digest.
fn hex_lower(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// The fixed date of a seeded commit.
const SEED_DATE: &str = "2026-01-01T00:00:00Z";
/// The fixed date of an advanced branch's commit.
const ADVANCE_DATE: &str = "2026-01-02T00:00:00Z";

impl SimState {
    /// Every recorded comment of one issue, oldest first.
    pub fn comments_of(&self, repository: &str, issue: u64) -> Vec<SimComment> {
        self.comments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&(repository.to_string(), issue))
            .cloned()
            .unwrap_or_default()
    }

    /// Scripts the next comment POST's response.
    pub fn script_next_post(&self, scripted: Scripted) {
        *self
            .scripted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(scripted);
    }

    /// Gates the next comment POST: it parks until [`GithubSim::release`].
    pub fn gate_next_post(&self) {
        *self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Arc::new(tokio::sync::Notify::new()));
    }

    // -- the ADR-0026 git-data model -------------------------------------

    /// Seeds a repository: one commit carrying `files` on `branch`. Returns
    /// the commit sha — the snapshot's base.
    pub fn seed_repo(&self, repository: &str, branch: &str, files: &[(&str, &str)]) -> String {
        let files: std::collections::BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(path, content)| (path.to_string(), content.as_bytes().to_vec()))
            .collect();
        let tree_sha = hash_files(&files);
        let sha = hash_commit(
            &tree_sha,
            &[],
            "seed",
            "sim <sim@sim.invalid>",
            "sim <sim@sim.invalid>",
            SEED_DATE,
        );
        let commit = SimCommit {
            sha: sha.clone(),
            tree_sha: tree_sha.clone(),
            parents: vec![],
            message: "seed".to_string(),
            author: "sim <sim@sim.invalid>".to_string(),
            date: SEED_DATE.to_string(),
            files: files.clone(),
        };
        let mut repos = self.repos.lock().unwrap_or_else(|p| p.into_inner());
        let repo = repos.entry(repository.to_string()).or_default();
        repo.trees.insert(tree_sha, files);
        repo.commits.insert(sha.clone(), commit);
        repo.refs.insert(format!("heads/{branch}"), sha.clone());
        sha
    }

    /// Advances a branch to a new commit carrying `files` — the base moved
    /// on (the divergent-base proof). Returns the new sha.
    pub fn advance_branch(&self, repository: &str, branch: &str, files: &[(&str, &str)]) -> String {
        let files: std::collections::BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(path, content)| (path.to_string(), content.as_bytes().to_vec()))
            .collect();
        let tree_sha = hash_files(&files);
        let mut repos = self.repos.lock().unwrap_or_else(|p| p.into_inner());
        let repo = repos.entry(repository.to_string()).or_default();
        let parent = repo
            .refs
            .get(&format!("heads/{branch}"))
            .cloned()
            .unwrap_or_default();
        let sha = hash_commit(
            &tree_sha,
            std::slice::from_ref(&parent),
            "advance",
            "sim <sim@sim.invalid>",
            "sim <sim@sim.invalid>",
            ADVANCE_DATE,
        );
        let commit = SimCommit {
            sha: sha.clone(),
            tree_sha: tree_sha.clone(),
            parents: vec![parent],
            message: "advance".to_string(),
            author: "sim <sim@sim.invalid>".to_string(),
            date: ADVANCE_DATE.to_string(),
            files: files.clone(),
        };
        repo.trees.insert(tree_sha, files);
        repo.commits.insert(sha.clone(), commit);
        repo.refs.insert(format!("heads/{branch}"), sha.clone());
        sha
    }

    /// Points a ref at a commit by hand — the human change of the
    /// never-overwrite proof.
    pub fn set_ref(&self, repository: &str, ref_path: &str, sha: &str) {
        let mut repos = self.repos.lock().unwrap_or_else(|p| p.into_inner());
        repos
            .entry(repository.to_string())
            .or_default()
            .refs
            .insert(ref_path.to_string(), sha.to_string());
    }

    /// The pull requests of a repository.
    pub fn prs_of(&self, repository: &str) -> Vec<SimPr> {
        self.repos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(repository)
            .map(|repo| repo.prs.clone())
            .unwrap_or_default()
    }

    /// The refs of a repository, as (path, sha) pairs.
    pub fn refs_of(&self, repository: &str) -> Vec<(String, String)> {
        self.repos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(repository)
            .map(|repo| {
                repo.refs
                    .iter()
                    .map(|(path, sha)| (path.clone(), sha.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A commit of a repository, when it exists.
    pub fn commit_of(&self, repository: &str, sha: &str) -> Option<SimCommit> {
        self.repos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(repository)
            .and_then(|repo| repo.commits.get(sha).cloned())
    }

    /// Gates the next codeload response: the snapshot download parks
    /// mid-flight until [`GithubSim::release_tarball`].
    pub fn gate_next_tarball(&self) {
        *self.tarball_gate.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Arc::new(tokio::sync::Notify::new()));
    }

    /// Gates the next ref create AFTER recording it: the crash between the
    /// effect and the response.
    pub fn gate_next_ref_create(&self) {
        *self.ref_gate.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Arc::new(tokio::sync::Notify::new()));
    }

    /// Gates the next pull-request create: it parks before recording;
    /// `record_on_release` decides whether the released request lands (F6 —
    /// the crash after the effect) or fails without recording (F5 — the
    /// crash before it).
    pub fn gate_next_pr_create(&self, record_on_release: bool) {
        *self
            .pr_create_gate
            .lock()
            .unwrap_or_else(|p| p.into_inner()) =
            Some((Arc::new(tokio::sync::Notify::new()), record_on_release));
    }

    /// Scripts the next pull-request create's response.
    pub fn script_next_pr_create(&self, scripted: Scripted) {
        *self
            .scripted_pr_create
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(scripted);
    }

    /// The next pull-request search answers empty even when a matching pull
    /// request exists.
    pub fn miss_next_search(&self) {
        *self
            .search_miss_once
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = true;
    }

    /// The codeload leg serves these bytes instead of the generated archive.
    pub fn override_tarball(&self, bytes: Vec<u8>) {
        *self
            .tarball_override
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(bytes);
    }
}

/// The simulated GitHub server.
pub struct GithubSim {
    /// The base URL.
    pub base: String,
    /// The shared state.
    pub state: Arc<SimState>,
    /// The serve task.
    _task: tokio::task::JoinHandle<()>,
    /// The codeload serve task.
    _codeload_task: tokio::task::JoinHandle<()>,
}

impl GithubSim {
    /// Spawns the sim on a free loopback port — plus the codeload leg on a
    /// second port (the redirect target of the tarball endpoint; a different
    /// port, so reqwest's cross-host redirect rule strips the Authorization
    /// header exactly as it does for real codeload).
    pub async fn spawn() -> SharedResult<Self> {
        let decoding_key = jsonwebtoken::DecodingKey::from_rsa_pem(SIM_APP_PUBLIC_PEM.as_bytes())
            .map_err(|e| format!("the sim public key does not parse: {e}"))?;
        let state = Arc::new(SimState {
            decoding_key,
            token_ttl: Mutex::new(Duration::from_secs(3600)),
            installations: Mutex::new(Vec::new()),
            comments: Mutex::new(HashMap::new()),
            token_mints: Mutex::new(Vec::new()),
            comment_posts: Mutex::new(Vec::new()),
            received_auth: Mutex::new(Vec::new()),
            jwt_failures: Mutex::new(Vec::new()),
            scripted: Mutex::new(None),
            gate: Mutex::new(None),
            next_comment_id: Mutex::new(1000),
            next_token: Mutex::new(0),
            repos: Mutex::new(HashMap::new()),
            codeload_base: Mutex::new(String::new()),
            git_calls: Mutex::new(Vec::new()),
            tarball_requests: Mutex::new(Vec::new()),
            codeload_auth: Mutex::new(Vec::new()),
            pr_create_attempts: Mutex::new(Vec::new()),
            tarball_gate: Mutex::new(None),
            ref_gate: Mutex::new(None),
            pr_create_gate: Mutex::new(None),
            scripted_pr_create: Mutex::new(None),
            search_miss_once: Mutex::new(false),
            tarball_override: Mutex::new(None),
        });
        let router = axum::Router::new()
            .route("/app/installations/{id}/access_tokens", post(mint_token))
            .route(
                "/repos/{owner}/{repo}/issues/{issue}/comments",
                axum::routing::get(list_comments).post(create_comment),
            )
            .route(
                "/repos/{owner}/{repo}/git/ref/heads/{*branch}",
                axum::routing::get(get_ref),
            )
            .route(
                "/repos/{owner}/{repo}/tarball/{sha}",
                axum::routing::get(tarball_redirect),
            )
            .route(
                "/repos/{owner}/{repo}/git/commits/{sha}",
                axum::routing::get(get_commit),
            )
            .route(
                "/repos/{owner}/{repo}/git/trees",
                axum::routing::post(create_tree),
            )
            .route(
                "/repos/{owner}/{repo}/git/commits",
                axum::routing::post(create_commit),
            )
            .route(
                "/repos/{owner}/{repo}/git/refs",
                axum::routing::post(create_ref),
            )
            .route(
                "/repos/{owner}/{repo}/pulls",
                axum::routing::get(search_pulls).post(create_pull),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        // the codeload leg: a second listener, the redirect target
        let codeload_router = axum::Router::new()
            .route(
                "/codeload/{owner}/{repo}/tar.gz/{sha}",
                axum::routing::get(codeload_tarball),
            )
            .with_state(state.clone());
        let codeload_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let codeload_addr = codeload_listener.local_addr()?;
        *state
            .codeload_base
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = format!("http://{codeload_addr}");
        let codeload_task = tokio::spawn(async move {
            let _ = axum::serve(codeload_listener, codeload_router).await;
        });
        Ok(GithubSim {
            base: format!("http://{addr}"),
            state,
            _task: task,
            _codeload_task: codeload_task,
        })
    }

    /// Releases a gated comment POST.
    pub fn release(&self) {
        if let Some(notify) = self
            .state
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }

    /// Releases a gated codeload response.
    pub fn release_tarball(&self) {
        if let Some(notify) = self
            .state
            .tarball_gate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }

    /// Releases a gated ref create.
    pub fn release_ref(&self) {
        if let Some(notify) = self
            .state
            .ref_gate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }

    /// Releases a gated pull-request create.
    pub fn release_pr_create(&self) {
        if let Some((notify, _)) = self
            .state
            .pr_create_gate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            notify.notify_waiters();
        }
    }
}

/// Records the Authorization header (the token arrived at the sim).
fn record_auth(state: &SimState, headers: &HeaderMap) {
    if let Some(auth) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    {
        state
            .received_auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(auth.to_string());
    }
}

/// `POST /app/installations/{id}/access_tokens`: verifies the App JWT (RS256
/// against the test key) and asserts the documented claims.
async fn mint_token(
    State(state): State<Arc<SimState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let Some(jwt) = auth.strip_prefix("Bearer ") else {
        return (StatusCode::UNAUTHORIZED, "a bearer JWT is required").into_response();
    };
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_exp = false; // the claims are asserted by hand below
    let claims = match jsonwebtoken::decode::<Value>(jwt, &state.decoding_key, &validation) {
        Ok(token) => token.claims,
        Err(error) => {
            state
                .jwt_failures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(format!("the App JWT does not verify: {error}"));
            return (StatusCode::UNAUTHORIZED, "the App JWT does not verify").into_response();
        }
    };
    let now = chrono::Utc::now().timestamp();
    let mut failures = Vec::new();
    if claims["iss"].as_str() != Some(SIM_APP_ID) {
        failures.push(format!(
            "the JWT iss is {}, not {SIM_APP_ID}",
            claims["iss"]
        ));
    }
    let iat = claims["iat"].as_i64().unwrap_or(i64::MAX);
    let exp = claims["exp"].as_i64().unwrap_or(i64::MIN);
    if iat > now {
        failures.push(format!("the JWT iat {iat} is not in the past"));
    }
    if exp <= now {
        failures.push(format!("the JWT exp {exp} is not in the future"));
    }
    if exp - iat > 660 {
        failures.push(format!(
            "the JWT lifetime {}s exceeds 10 minutes + skew",
            exp - iat
        ));
    }
    if !failures.is_empty() {
        state
            .jwt_failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(failures);
        return (StatusCode::UNAUTHORIZED, "the App JWT claims are wrong").into_response();
    }
    if !state
        .installations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&id)
    {
        return (StatusCode::NOT_FOUND, "unknown installation").into_response();
    }
    state
        .token_mints
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(id);
    let mut sequence = state
        .next_token
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *sequence += 1;
    let ttl = *state
        .token_ttl
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let expires_at = chrono::Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default();
    axum::Json(json!({
        "token": format!("ghs_sim_{sequence}"),
        "expires_at": expires_at.to_rfc3339(),
    }))
    .into_response()
}

/// `GET /repos/{owner}/{repo}/issues/{issue}/comments`: newest-first,
/// `per_page`/`page` pagination.
async fn list_comments(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, issue)): Path<(String, String, u64)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    let per_page: usize = query
        .get("per_page")
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(30);
    let page: usize = query
        .get("page")
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(1);
    let newest_first = query.get("direction").map(String::as_str) == Some("desc");
    let comments = state.comments_of(&repository, issue);
    let mut ordered: Vec<&SimComment> = comments.iter().collect();
    if newest_first {
        ordered.reverse();
    }
    let start = (page.saturating_sub(1)) * per_page;
    let slice: Vec<Value> = ordered
        .into_iter()
        .skip(start)
        .take(per_page)
        .map(|comment| {
            json!({
                "id": comment.id,
                "body": comment.body,
                "html_url": format!("https://sim.invalid/{repository}/issues/{issue}#issuecomment-{}", comment.id),
            })
        })
        .collect();
    axum::Json(slice).into_response()
}

/// `POST /repos/{owner}/{repo}/issues/{issue}/comments`: honors the
/// one-shot script and the gate, else creates the comment.
async fn create_comment(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, issue)): Path<(String, String, u64)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    state
        .comment_posts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((repository.clone(), issue));
    if let Some(scripted) = state
        .scripted
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        match scripted {
            Scripted::Status(status, headers) => {
                let mut response = (
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    "scripted",
                )
                    .into_response();
                for (name, value) in headers {
                    if let (Ok(name), Ok(value)) = (
                        name.parse::<axum::http::header::HeaderName>(),
                        value.parse::<axum::http::header::HeaderValue>(),
                    ) {
                        response.headers_mut().insert(name, value);
                    }
                }
                return response;
            }
        }
    }
    let Some(text) = body["body"].as_str() else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "a body is required").into_response();
    };
    let id = {
        let mut next = state
            .next_comment_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *next += 1;
        *next
    };
    // the comment lands before the gate: a connector killed while the
    // response is parked crashed between the POST and the journal complete
    state
        .comments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry((repository.clone(), issue))
        .or_default()
        .push(SimComment {
            id,
            body: text.to_string(),
        });
    let gate = state
        .gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(gate) = gate {
        gate.notified().await;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "id": id,
            "body": text,
            "html_url": format!("https://sim.invalid/{repository}/issues/{issue}#issuecomment-{id}"),
        })),
    )
        .into_response()
}

/// A `labeled` issues delivery payload.
pub fn labeled_delivery(
    installation_id: u64,
    repository_id: u64,
    repository: &str,
    issue_number: u64,
    label: &str,
) -> Value {
    json!({
        "action": "labeled",
        "installation": { "id": installation_id },
        "repository": { "id": repository_id, "full_name": repository },
        "label": { "name": label },
        "issue": {
            "number": issue_number,
            "title": "The flaky test",
            "body": "It fails one run in five.",
            "html_url": format!("https://sim.invalid/{repository}/issues/{issue_number}"),
        },
    })
}

/// An import-family issues delivery payload (ADR-0035 §6): one action of
/// `opened` / `edited` / `closed` / `reopened`, with the issue's stable
/// provider id, its labels and its freshness timestamp — the coordinates
/// the connector's mapping consumes.
#[allow(clippy::too_many_arguments)]
pub fn issue_delivery(
    action: &str,
    installation_id: u64,
    repository_id: u64,
    repository: &str,
    issue_id: u64,
    issue_number: u64,
    title: &str,
    body: Option<&str>,
    labels: &[&str],
    updated_at: &str,
) -> Value {
    json!({
        "action": action,
        "installation": { "id": installation_id },
        "repository": { "id": repository_id, "full_name": repository },
        "issue": {
            "id": issue_id,
            "number": issue_number,
            "title": title,
            "body": body,
            "html_url": format!("https://sim.invalid/{repository}/issues/{issue_number}"),
            "updated_at": updated_at,
            "labels": labels.iter().map(|name| json!({ "name": name })).collect::<Vec<_>>(),
        },
    })
}

// ---------------------------------------------------------------------------
// The ADR-0026 git-data endpoints: refs, commits, trees, pulls and the
// tarball/codeload legs. Shas are deterministic — content-addressed like
// git — so a re-executed publish recomputes the identical commit and the
// ref adoption compares equal.
// ---------------------------------------------------------------------------

/// Records one git-data call.
fn record_call(state: &SimState, call: String) {
    state
        .git_calls
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(call);
}

/// `GET /repos/{owner}/{repo}/git/ref/heads/{*branch}`: the branch
/// resolution (the snapshot's base) and the ref read (the publish's
/// adoption) share the route — a branch name may carry slashes.
async fn get_ref(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(
        &state,
        format!("GET /repos/{repository}/git/ref/heads/{branch}"),
    );
    let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let Some(repo) = repos.get(&repository) else {
        return (StatusCode::NOT_FOUND, "unknown repository").into_response();
    };
    match repo.refs.get(&format!("heads/{branch}")) {
        Some(sha) => axum::Json(json!({
            "ref": format!("refs/heads/{branch}"),
            "object": { "sha": sha, "type": "commit" },
        }))
        .into_response(),
        None => (StatusCode::NOT_FOUND, "unknown ref").into_response(),
    }
}

/// `GET /repos/{owner}/{repo}/tarball/{sha}`: 302 to the codeload leg —
/// GitHub's redirect shape; reqwest strips the Authorization header on the
/// cross-port hop, exactly as it does for real codeload.
async fn tarball_redirect(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, sha)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("GET /repos/{repository}/tarball/{sha}"));
    state
        .tarball_requests
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((repository.clone(), sha.clone()));
    {
        let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
        let known = repos
            .get(&repository)
            .is_some_and(|repo| repo.commits.contains_key(&sha));
        if !known
            && state
                .tarball_override
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_none()
        {
            return (StatusCode::NOT_FOUND, "unknown commit").into_response();
        }
    }
    let codeload = state
        .codeload_base
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    (
        StatusCode::FOUND,
        [(
            axum::http::header::LOCATION,
            format!("{codeload}/codeload/{owner}/{repo}/tar.gz/{sha}"),
        )],
    )
        .into_response()
}

/// `GET /codeload/{owner}/{repo}/tar.gz/{sha}`: the archive bytes. The
/// Authorization header is recorded — it must never arrive here.
async fn codeload_tarball(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, sha)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(auth) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    {
        state
            .codeload_auth
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(auth.to_string());
    }
    let gate = state
        .tarball_gate
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(gate) = gate {
        gate.notified().await;
    }
    let override_bytes = state
        .tarball_override
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let bytes = match override_bytes {
        Some(bytes) => bytes,
        None => {
            let repository = format!("{owner}/{repo}");
            let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
            let Some(commit) = repos
                .get(&repository)
                .and_then(|repo| repo.commits.get(&sha))
            else {
                return (StatusCode::NOT_FOUND, "unknown commit").into_response();
            };
            build_tarball(&owner, &repo, &sha, &commit.files)
        }
    };
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/gzip")],
        bytes,
    )
        .into_response()
}

/// Builds a git-archive-shaped tarball: a pax global header, the
/// `{owner}-{repo}-{short-sha}/` top-level prefix, directory entries, then
/// the files.
fn build_tarball(
    owner: &str,
    repo: &str,
    sha: &str,
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let short = &sha[..7.min(sha.len())];
    let prefix = format!("{owner}-{repo}-{short}");
    let encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut pax = tar::Header::new_gnu();
    pax.set_entry_type(tar::EntryType::XGlobalHeader);
    pax.set_size(0);
    pax.set_cksum();
    builder
        .append_data(&mut pax, "pax_global_header", &[][..])
        .expect("the pax header");
    // the directory entries, git-archive shaped
    let mut dirs = std::collections::BTreeSet::new();
    for path in files.keys() {
        let mut current = String::new();
        for segment in path.split('/').take(path.split('/').count() - 1) {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(segment);
            dirs.insert(current.clone());
        }
    }
    let mut append = |path: &str, kind: tar::EntryType, content: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(if kind == tar::EntryType::Directory {
            0o755
        } else {
            0o644
        });
        header.set_mtime(1_700_000_000);
        header.set_size(content.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, path, content)
            .expect("the entry");
    };
    append(&prefix, tar::EntryType::Directory, &[]);
    for dir in dirs {
        append(&format!("{prefix}/{dir}"), tar::EntryType::Directory, &[]);
    }
    for (path, content) in files {
        append(
            &format!("{prefix}/{path}"),
            tar::EntryType::Regular,
            content,
        );
    }
    let encoder = builder.into_inner().expect("the tar finishes");
    encoder.finish().expect("the gzip finishes")
}

/// `GET /repos/{owner}/{repo}/git/commits/{sha}`: the base-commit read.
async fn get_commit(
    State(state): State<Arc<SimState>>,
    Path((owner, repo, sha)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("GET /repos/{repository}/git/commits/{sha}"));
    let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let Some(commit) = repos
        .get(&repository)
        .and_then(|repo| repo.commits.get(&sha))
    else {
        return (StatusCode::NOT_FOUND, "unknown commit").into_response();
    };
    axum::Json(json!({
        "sha": commit.sha,
        "message": commit.message,
        "tree": { "sha": commit.tree_sha },
        "parents": commit.parents.iter().map(|sha| json!({ "sha": sha })).collect::<Vec<_>>(),
        "committer": { "date": commit.date },
    }))
    .into_response()
}

/// `POST /repos/{owner}/{repo}/git/trees`: applies the changes over the
/// base tree — upserts with inline content, `sha: null` deletions.
async fn create_tree(
    State(state): State<Arc<SimState>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("POST /repos/{repository}/git/trees"));
    let Some(base_tree) = body["base_tree"].as_str() else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "a base_tree is required").into_response();
    };
    let mut repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let Some(repo) = repos.get_mut(&repository) else {
        return (StatusCode::NOT_FOUND, "unknown repository").into_response();
    };
    let Some(mut files) = repo.trees.get(base_tree).cloned() else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "the base_tree does not exist",
        )
            .into_response();
    };
    let Some(entries) = body["tree"].as_array() else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "a tree is required").into_response();
    };
    if entries.is_empty() {
        // the real API rejects an empty tree — the sim mirrors it, so an
        // empty POST can never hide here what GitHub would refuse
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "the tree must not be empty",
        )
            .into_response();
    }
    for entry in entries {
        let Some(path) = entry["path"].as_str() else {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "an entry path is required",
            )
                .into_response();
        };
        // a deletion carries an explicit `sha: null`; an upsert omits `sha`
        // and carries inline content
        if entry.get("sha").is_some_and(Value::is_null) {
            if files.remove(path).is_none() {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("the deletion `{path}` does not exist in the base tree"),
                )
                    .into_response();
            }
        } else {
            let Some(content) = entry["content"].as_str() else {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "an upsert entry carries inline content",
                )
                    .into_response();
            };
            files.insert(path.to_string(), content.as_bytes().to_vec());
        }
    }
    let tree_sha = hash_files(&files);
    repo.trees.insert(tree_sha.clone(), files);
    (StatusCode::CREATED, axum::Json(json!({ "sha": tree_sha }))).into_response()
}

/// `POST /repos/{owner}/{repo}/git/commits`: the deterministic commit sha —
/// a pure function of tree, parents, message, author and committer.
async fn create_commit(
    State(state): State<Arc<SimState>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("POST /repos/{repository}/git/commits"));
    let (Some(message), Some(tree)) = (body["message"].as_str(), body["tree"].as_str()) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "a message and a tree are required",
        )
            .into_response();
    };
    let parents: Vec<String> = body["parents"]
        .as_array()
        .map(|parents| {
            parents
                .iter()
                .filter_map(|parent| parent.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let person = |key: &str| {
        let name = body[key]["name"].as_str().unwrap_or_default();
        let email = body[key]["email"].as_str().unwrap_or_default();
        let date = body[key]["date"].as_str().unwrap_or_default();
        (format!("{name} <{email}>"), date.to_string())
    };
    let (author, author_date) = person("author");
    let (committer, committer_date) = person("committer");
    let mut repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let Some(repo) = repos.get_mut(&repository) else {
        return (StatusCode::NOT_FOUND, "unknown repository").into_response();
    };
    let Some(files) = repo.trees.get(tree).cloned() else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "the tree does not exist").into_response();
    };
    for parent in &parents {
        if !repo.commits.contains_key(parent) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("the parent `{parent}` does not exist"),
            )
                .into_response();
        }
    }
    let sha = hash_commit(
        tree,
        &parents,
        message,
        &author,
        &committer,
        &committer_date,
    );
    repo.commits.insert(
        sha.clone(),
        SimCommit {
            sha: sha.clone(),
            tree_sha: tree.to_string(),
            parents,
            message: message.to_string(),
            author,
            date: if committer_date.is_empty() {
                author_date
            } else {
                committer_date
            },
            files,
        },
    );
    (StatusCode::CREATED, axum::Json(json!({ "sha": sha }))).into_response()
}

/// `POST /repos/{owner}/{repo}/git/refs`: creates the ref; an existing ref
/// is the 422 "Reference already exists" of the adoption path. The gate
/// parks AFTER recording — the crash between the effect and the response.
async fn create_ref(
    State(state): State<Arc<SimState>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("POST /repos/{repository}/git/refs"));
    let (Some(ref_name), Some(sha)) = (body["ref"].as_str(), body["sha"].as_str()) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "a ref and a sha are required",
        )
            .into_response();
    };
    let Some(path) = ref_name.strip_prefix("refs/") else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "the ref misses its `refs/` prefix",
        )
            .into_response();
    };
    {
        let mut repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
        let Some(repo) = repos.get_mut(&repository) else {
            return (StatusCode::NOT_FOUND, "unknown repository").into_response();
        };
        if !repo.commits.contains_key(sha) {
            return (StatusCode::UNPROCESSABLE_ENTITY, "Object does not exist").into_response();
        }
        if repo.refs.contains_key(path) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({ "message": "Reference already exists" })),
            )
                .into_response();
        }
        repo.refs.insert(path.to_string(), sha.to_string());
    }
    let gate = state
        .ref_gate
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(gate) = gate {
        gate.notified().await;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({ "ref": ref_name, "object": { "sha": sha } })),
    )
        .into_response()
}

/// `GET /repos/{owner}/{repo}/pulls?head={owner}:{branch}&state=open`: the
/// adoption search. The `miss_next_search` knob hides an existing pull
/// request once (the read-after-write inconsistency of ADR-0026 §5).
async fn search_pulls(
    State(state): State<Arc<SimState>>,
    Path((owner, repo)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("GET /repos/{repository}/pulls"));
    let head = query.get("head").cloned().unwrap_or_default();
    let branch = head.split(':').next_back().unwrap_or(&head);
    if *state
        .search_miss_once
        .lock()
        .unwrap_or_else(|p| p.into_inner())
    {
        *state
            .search_miss_once
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = false;
        return axum::Json(json!([])).into_response();
    }
    let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let found: Vec<Value> = repos
        .get(&repository)
        .map(|repo| {
            repo.prs
                .iter()
                .filter(|pr| pr.head == branch)
                .map(|pr| {
                    json!({
                        "number": pr.number,
                        "html_url": pr.html_url,
                        "head": { "ref": pr.head },
                        "base": { "ref": pr.base },
                        "state": "open",
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    axum::Json(found).into_response()
}

/// `POST /repos/{owner}/{repo}/pulls`: creates the pull request. The gate
/// parks BEFORE recording — the released request lands (F6) or fails
/// without recording (F5).
async fn create_pull(
    State(state): State<Arc<SimState>>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    record_auth(&state, &headers);
    let repository = format!("{owner}/{repo}");
    record_call(&state, format!("POST /repos/{repository}/pulls"));
    let (Some(title), Some(head), Some(base)) = (
        body["title"].as_str(),
        body["head"].as_str(),
        body["base"].as_str(),
    ) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "a title, a head and a base are required",
        )
            .into_response();
    };
    let branch = head.split(':').next_back().unwrap_or(head);
    state
        .pr_create_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(branch.to_string());
    if let Some(scripted) = state
        .scripted_pr_create
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
    {
        match scripted {
            Scripted::Status(status, headers) => {
                let mut response = (
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    "scripted",
                )
                    .into_response();
                for (name, value) in headers {
                    if let (Ok(name), Ok(value)) = (
                        name.parse::<axum::http::header::HeaderName>(),
                        value.parse::<axum::http::header::HeaderValue>(),
                    ) {
                        response.headers_mut().insert(name, value);
                    }
                }
                return response;
            }
        }
    }
    {
        let repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
        let Some(repo) = repos.get(&repository) else {
            return (StatusCode::NOT_FOUND, "unknown repository").into_response();
        };
        if repo.prs.iter().any(|pr| pr.head == branch) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({ "message": "A pull request already exists" })),
            )
                .into_response();
        }
        if !repo.refs.contains_key(&format!("heads/{branch}")) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({ "message": "the head branch does not exist" })),
            )
                .into_response();
        }
    }
    let gate = state
        .pr_create_gate
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some((gate, record_on_release)) = gate {
        gate.notified().await;
        if !record_on_release {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the parked create died with the connector",
            )
                .into_response();
        }
    }
    let mut repos = state.repos.lock().unwrap_or_else(|p| p.into_inner());
    let repo = repos.get_mut(&repository).expect("the repository");
    repo.next_pr_number += 1;
    let number = repo.next_pr_number;
    let html_url = format!("https://sim.invalid/{repository}/pull/{number}");
    repo.prs.push(SimPr {
        number,
        head: branch.to_string(),
        base: base.to_string(),
        title: title.to_string(),
        body: body["body"].as_str().unwrap_or_default().to_string(),
        html_url: html_url.clone(),
    });
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "number": number,
            "html_url": html_url,
            "head": { "ref": branch },
            "base": { "ref": base },
        })),
    )
        .into_response()
}

/// Sends one signed webhook delivery to the connector ingress.
pub async fn deliver(
    ingress_base: &str,
    secret: &str,
    delivery_id: &str,
    event: &str,
    payload: &Value,
) -> SharedResult<(StatusCode, String)> {
    let body = serde_json::to_vec(payload)?;
    let response = reqwest::Client::new()
        .post(format!("{ingress_base}/webhooks/github"))
        .header("x-github-delivery", delivery_id)
        .header("x-github-event", event)
        .header(
            "x-hub-signature-256",
            aioverload_connectors::ingress::sign_hmac_sha256(secret, &body),
        )
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    Ok((status, text))
}
