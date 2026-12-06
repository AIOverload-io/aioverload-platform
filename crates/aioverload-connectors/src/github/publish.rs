//! The `github.pull_request.publish` action handler (ADR-0026 §3, §5):
//! download the change-set artifact from the launcher's artifacts prefix,
//! re-validate everything, then perform exactly six Git Data API calls
//! inside the hold — no git binary, no `.git`, no credential anywhere near
//! the agent. The branch is deterministic (`aioverload/change-<seid>`), the
//! commit SHA is a pure function of the change (pinned identity and date),
//! and a crash between two effects heals on re-execution: the ref create
//! 422s → the existing ref is read and adopted when it points at the same
//! commit (a human or another attempt's move is never overwritten), the
//! head search finds the pull request → adopted, never a second one. No
//! exactly-once claim: at-least-once with the journal's replay, the
//! lease-reclaim adoption and the deterministic outcome id.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aioverload_events::action::{ActionCommand, ChangeSet};
use aioverload_events::command_guard::CommandRequest;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::tracing;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::consumer::{self, Timing};
use crate::github::client::{
    CommitIdentity, GithubCallError, GithubClient, PrCreateError, RefCreation, TreeChange,
    with_short_retry,
};
use crate::github::config::RepositoryEntry;

/// The download bound of the change-set JSON: the decoded bounds (100
/// paths, 512 KiB per file, 2 MiB total) inflate to ≈2.7 MiB of base64 —
/// 4 MiB leaves room for the JSON shape and no more.
pub const CHANGE_SET_DOWNLOAD_CAP: u64 = 4 * 1024 * 1024;
/// The pull-request title bound (the vendor's 256 chars), truncation note
/// included.
pub const TITLE_BOUND: usize = 256;
/// The visible truncation note appended when the title is cut.
const TITLE_TRUNCATION_NOTE: &str = "… (truncated by the github connector)";
/// The fixed author/committer identity of a published commit (ADR-0026 §5):
/// a constant, so the commit SHA is a pure function of the change.
pub const COMMIT_IDENTITY: CommitIdentity = CommitIdentity {
    name: "aioverload[bot]",
    email: "aioverload[bot]@users.noreply.github.com",
};

/// Bounds the pull-request title to 256 chars, UTF-8 safe, with the visible
/// note — the same pattern as the comment's `bound_body`.
fn bound_title(title: &str) -> String {
    if title.chars().count() <= TITLE_BOUND {
        return title.to_string();
    }
    let keep = TITLE_BOUND.saturating_sub(TITLE_TRUNCATION_NOTE.chars().count() + 1);
    let truncated: String = title.chars().take(keep).collect();
    format!("{truncated} {TITLE_TRUNCATION_NOTE}")
}

/// The `github.pull_request.publish` handler: the GitHub client, the timing
/// budget, the repository catalog, the object store and the launcher's
/// artifacts prefix.
pub struct PublishHandler {
    /// The GitHub App client.
    client: GithubClient,
    /// The timing budget.
    timing: Timing,
    /// The allowlisted repository catalog (ADR-0026 §4).
    repositories: Arc<BTreeMap<String, RepositoryEntry>>,
    /// The object store of the hand-off; `None` fails the action
    /// deterministically.
    objects: Option<Arc<dyn ObjectStore>>,
    /// The launcher's artifacts key prefix: change-set keys are read only
    /// under `<prefix>/runs/` (ADR-0026 §3).
    change_set_prefix: String,
}

impl PublishHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(
        client: GithubClient,
        timing: Timing,
        repositories: Arc<BTreeMap<String, RepositoryEntry>>,
        objects: Option<Arc<dyn ObjectStore>>,
        change_set_prefix: String,
    ) -> Self {
        PublishHandler {
            client,
            timing,
            repositories,
            objects,
            change_set_prefix,
        }
    }

    /// The effect, inside the hold: validate, then the six calls of
    /// ADR-0026 §3 with the §5 adoption rules.
    ///
    /// # Errors
    ///
    /// Returns the deterministic cause of the failure.
    pub async fn execute(&self, request: &CommandRequest<ActionCommand>) -> Result<Value, String> {
        let command = &request.envelope.payload;
        let step_execution_id = command.step_execution_id;
        let params = &command.action.params;
        let key = params["repository"]
            .as_str()
            .ok_or("the action params carry no `repository` string")?;
        let entry = self
            .repositories
            .get(key)
            .ok_or_else(|| format!("the repository catalog carries no `{key}` entry"))?;
        let base_sha = params["base_sha"]
            .as_str()
            .ok_or("the action params carry no `base_sha` string")?;
        validate_base_sha(base_sha)?;
        let change_set_key = params["change_set_key"]
            .as_str()
            .ok_or("the action params carry no `change_set_key` string")?;
        let title = params["title"]
            .as_str()
            .ok_or("the action params carry no `title` string")?;
        let body = params["body"]
            .as_str()
            .ok_or("the action params carry no `body` string")?;
        // the title and body are bounded before any GitHub effect — the
        // bounded values ride the commit message, the create and every
        // retry/adoption alike: one pure function of the input, so the
        // determinism of ADR-0026 §5 holds
        let title = bound_title(title);
        let marker = format!("<!-- aioverload:effect:{step_execution_id} -->");
        let pr_body = crate::github::comment::bound_body(body, &marker);
        // the prefix rule bites before any object-store call (ADR-0026 §3's
        // defense in depth against a confused-deputy key)
        validate_change_set_key(&self.change_set_prefix, change_set_key)?;
        let objects = self
            .objects
            .as_ref()
            .ok_or_else(|| "the publish hand-off needs the objects.s3 configuration".to_string())?;
        let deadline = Instant::now() + self.timing.hold;

        // the change-set: download bounded, parse, re-validate with the
        // common rules and the GitHub rules
        let bytes = with_short_retry(deadline, self.timing.max_retry_after, || {
            let objects = objects.clone();
            async move {
                let bytes = objects
                    .get_range(
                        &aioverload_shared::object_store::path::Path::from(change_set_key),
                        0..CHANGE_SET_DOWNLOAD_CAP + 1,
                    )
                    .await
                    .map_err(|e| GithubCallError::Transient {
                        cause: format!("the change-set download failed: {e}"),
                        retry_after: None,
                        reset: None,
                    })?;
                if bytes.len() as u64 > CHANGE_SET_DOWNLOAD_CAP {
                    return Err(GithubCallError::Deterministic(format!(
                        "the change-set `{change_set_key}` exceeds the {CHANGE_SET_DOWNLOAD_CAP}-byte download bound"
                    )));
                }
                Ok(bytes.to_vec())
            }
        })
        .await
        .map_err(|e| e.to_string())?;
        let change_set: ChangeSet = serde_json::from_slice(&bytes)
            .map_err(|e| format!("the change-set `{change_set_key}` does not parse: {e}"))?;
        change_set.validate().map_err(|e| e.to_string())?;
        let changes = tree_changes(&change_set)?;

        // the six calls of ADR-0026 §3 — never an update-ref, never a force
        let commit = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client
                .get_commit(entry.installation, &entry.owner_repo, base_sha)
        })
        .await
        .map_err(|e| e.to_string())?;
        let tree = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client.create_tree(
                entry.installation,
                &entry.owner_repo,
                &commit.tree_sha,
                &changes,
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        let branch = branch_name(step_execution_id);
        let commit_sha = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client.create_commit(
                entry.installation,
                &entry.owner_repo,
                &title,
                &tree,
                base_sha,
                &COMMIT_IDENTITY,
                &commit.committer_date,
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        let mut adopted = false;
        let ref_name = format!("refs/heads/{branch}");
        let creation = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client.create_ref(
                entry.installation,
                &entry.owner_repo,
                &ref_name,
                &commit_sha,
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        if creation == RefCreation::AlreadyExists {
            // the crash-healing adoption of ADR-0026 §5: the existing ref is
            // read and adopted only when it points at this attempt's exact
            // commit — a human or another attempt's move is never overwritten
            let ref_path = format!("heads/{branch}");
            let existing = with_short_retry(deadline, self.timing.max_retry_after, || {
                self.client
                    .get_ref(entry.installation, &entry.owner_repo, &ref_path)
            })
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                format!("the ref create of `{ref_name}` conflicted but the ref read found nothing")
            })?;
            if existing != commit_sha {
                return Err(format!(
                    "the branch `{branch}` already exists and points at {existing}, not at this attempt's commit {commit_sha} — refusing to overwrite it"
                ));
            }
            adopted = true;
        }
        let head = format!("{}:{branch}", entry.owner());
        if let Some(pr) = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client
                .find_open_pr(entry.installation, &entry.owner_repo, &head)
        })
        .await
        .map_err(|e| e.to_string())?
        {
            return Ok(publish_output(&pr, &branch, base_sha, true));
        }
        let created = create_pr_with_retry(
            &self.client,
            deadline,
            self.timing.max_retry_after,
            entry,
            &title,
            &branch,
            &pr_body,
        )
        .await;
        match created {
            Ok(pr) => Ok(publish_output(&pr, &branch, base_sha, adopted)),
            Err(PrCreateError::Conflict) => {
                // a just-created pull request can hide from the list read
                // (ADR-0026 §5's recorded residual): one re-search before the
                // deterministic error
                match self
                    .client
                    .find_open_pr(entry.installation, &entry.owner_repo, &head)
                    .await
                {
                    Ok(Some(pr)) => Ok(publish_output(&pr, &branch, base_sha, true)),
                    Ok(None) => Err(format!(
                        "the pull-request create of `{branch}` was refused (422) and no existing pull request was found"
                    )),
                    Err(error) => Err(error.to_string()),
                }
            }
            Err(PrCreateError::Call(error)) => Err(error.to_string()),
        }
    }
}

/// The publish's success output (ADR-0026 §3).
fn publish_output(
    pr: &crate::github::client::PullRequest,
    branch: &str,
    base_sha: &str,
    adopted: bool,
) -> Value {
    json!({
        "provider": "github",
        "url": pr.html_url,
        "number": pr.number,
        "branch": branch,
        "base_sha": base_sha,
        "adopted": adopted,
    })
}

/// The deterministic branch of one attempt (ADR-0026 §5): unique per
/// attempt, identical across its retries.
#[must_use]
pub fn branch_name(step_execution_id: Uuid) -> String {
    format!("aioverload/change-{step_execution_id}")
}

/// The base SHA shape: 40 (SHA-1) or 64 (SHA-256) lowercase hex — anything
/// else is refused before it reaches a URL path or a JSON body.
///
/// # Errors
///
/// Returns the rule the value breaks.
pub fn validate_base_sha(base_sha: &str) -> Result<(), String> {
    let hex = base_sha.chars().all(|c| c.is_ascii_hexdigit());
    let lower = base_sha.chars().any(|c| c.is_ascii_uppercase());
    if !hex || lower || !(base_sha.len() == 40 || base_sha.len() == 64) {
        return Err(format!(
            "the base_sha `{base_sha}` is not a 40- or 64-char lowercase hex commit id"
        ));
    }
    Ok(())
}

/// The change-set key rule (ADR-0026 §3): under the launcher's configured
/// artifacts prefix only, no `..` — enforced before any object-store call.
///
/// # Errors
///
/// Returns the rule the key breaks.
pub fn validate_change_set_key(prefix: &str, key: &str) -> Result<(), String> {
    let expected = format!("{prefix}/runs/");
    if !key.starts_with(&expected) || key.contains("..") {
        return Err(format!(
            "the change-set key `{key}` is outside the `{expected}` prefix"
        ));
    }
    Ok(())
}

/// The change-set as Git Data tree changes (ADR-0026 §3): the GitHub rules
/// on top of the common validation — `.git/**` and `.github/workflows/**`
/// refused (workflow files need a permission the App does not have), text
/// content only (binary → deterministic error).
///
/// # Errors
///
/// Returns the first rule the change-set breaks.
pub fn tree_changes(change_set: &ChangeSet) -> Result<Vec<TreeChange>, String> {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let mut changes = Vec::with_capacity(change_set.files.len() + change_set.deletions.len());
    for file in &change_set.files {
        validate_github_path(&file.path)?;
        let decoded = engine
            .decode(&file.content_base64)
            .map_err(|e| format!("the change-set file `{}` is not base64: {e}", file.path))?;
        if decoded.contains(&0) {
            return Err(format!(
                "the change-set file `{}` is binary — text content only",
                file.path
            ));
        }
        let content = String::from_utf8(decoded).map_err(|_| {
            format!(
                "the change-set file `{}` is not UTF-8 text — text content only",
                file.path
            )
        })?;
        changes.push(TreeChange::Upsert {
            path: file.path.clone(),
            content,
        });
    }
    for path in &change_set.deletions {
        validate_github_path(path)?;
        changes.push(TreeChange::Delete { path: path.clone() });
    }
    Ok(changes)
}

/// The GitHub-specific path rules of ADR-0026 §3, on top of the common
/// change-set path validation: a `.git` component at any depth (ASCII
/// case-insensitive — a nested `.git` directory is a repository inside the
/// repository), and the root-anchored `.github/workflows/**` (workflow
/// files need a permission the App does not have).
fn validate_github_path(path: &str) -> Result<(), String> {
    if path
        .split('/')
        .any(|component| component.eq_ignore_ascii_case(".git"))
    {
        return Err(format!(
            "the change-set path `{path}` rides a `.git` component"
        ));
    }
    let mut components = path.split('/');
    let first = components.next().unwrap_or_default();
    if first == ".github" && components.next() == Some("workflows") {
        return Err(format!(
            "the change-set path `{path}` rides `.github/workflows` — workflow files need a permission the App does not have"
        ));
    }
    Ok(())
}

/// The pull-request create with the hold's one-short-retry discipline —
/// [`with_short_retry`]'s mirror that preserves the 422 conflict for the
/// adoption re-search.
async fn create_pr_with_retry(
    client: &GithubClient,
    deadline: Instant,
    max_retry_after: Duration,
    entry: &RepositoryEntry,
    title: &str,
    branch: &str,
    body: &str,
) -> Result<crate::github::client::PullRequest, PrCreateError> {
    match client
        .create_pr(
            entry.installation,
            &entry.owner_repo,
            title,
            branch,
            &entry.base_branch,
            body,
        )
        .await
    {
        Err(PrCreateError::Call(GithubCallError::Transient {
            cause,
            retry_after,
            reset,
        })) => {
            let wait = retry_after.unwrap_or(Duration::ZERO);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if wait <= max_retry_after && wait < remaining {
                tracing::warn!(?wait, "{cause}; waiting once inside the hold");
                tokio::time::sleep(wait).await;
                match client
                    .create_pr(
                        entry.installation,
                        &entry.owner_repo,
                        title,
                        branch,
                        &entry.base_branch,
                        body,
                    )
                    .await
                {
                    Err(PrCreateError::Call(GithubCallError::Transient {
                        cause, reset, ..
                    })) => Err(PrCreateError::Call(GithubCallError::Deterministic(
                        consumer::deterministic_cause(&cause, reset),
                    ))),
                    other => other,
                }
            } else {
                Err(PrCreateError::Call(GithubCallError::Deterministic(
                    consumer::deterministic_cause(&cause, reset),
                )))
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aioverload_events::action::ChangeSetFile;

    fn change_set(files: &[(&str, &[u8])], deletions: &[&str]) -> ChangeSet {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        ChangeSet {
            files: files
                .iter()
                .map(|(path, content)| ChangeSetFile {
                    path: path.to_string(),
                    content_base64: engine.encode(content),
                })
                .collect(),
            deletions: deletions.iter().map(|path| path.to_string()).collect(),
        }
    }

    #[test]
    fn the_branch_is_deterministic_per_attempt() {
        let seid = Uuid::now_v7();
        assert_eq!(branch_name(seid), format!("aioverload/change-{seid}"));
        assert_eq!(branch_name(seid), branch_name(seid));
        assert_ne!(branch_name(seid), branch_name(Uuid::now_v7()));
    }

    #[test]
    fn the_base_sha_shape_bites() {
        assert!(validate_base_sha(&"a".repeat(40)).is_ok());
        assert!(validate_base_sha(&"0123456789abcdef".repeat(4)).is_ok());
        assert!(validate_base_sha(&"b".repeat(64)).is_ok());
        for bad in [
            "",
            "abc",
            &"a".repeat(39),
            &"a".repeat(41),
            &"A".repeat(40),
            &"g".repeat(40),
            "../..",
        ] {
            assert!(validate_base_sha(bad).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn the_change_set_key_rule_bites_before_any_store_call() {
        assert!(validate_change_set_key("launcher", "launcher/runs/r1/change-set-x.json").is_ok());
        for bad in [
            "other/runs/r1/change-set-x.json",
            "launcher/other/change-set-x.json",
            "launcher/runs/../secrets",
            "connectors/github/snapshots/x.tar.gz",
            "",
        ] {
            assert!(
                validate_change_set_key("launcher", bad).is_err(),
                "{bad} is refused"
            );
        }
    }

    #[test]
    fn the_github_rules_bite() {
        let good = change_set(
            &[("src/foo.rs", b"fn foo() {}\n".as_slice())],
            &["src/old.rs"],
        );
        let changes = tree_changes(&good).expect("a valid change-set");
        assert_eq!(changes.len(), 2);
        assert!(matches!(&changes[0], TreeChange::Upsert { path, content }
            if path == "src/foo.rs" && content == "fn foo() {}\n"));
        assert!(matches!(&changes[1], TreeChange::Delete { path } if path == "src/old.rs"));

        for (path, content) in [
            (".git/config", b"x".as_slice()),
            ("src/.git/config", b"x".as_slice()),
            (".GIT/config", b"x".as_slice()),
            ("deep/nested/.Git/hooks/hook", b"x".as_slice()),
            (".github/workflows/ci.yml", b"on: push".as_slice()),
            ("src/binary.bin", b"a\0b".as_slice()),
            ("src/latin1.txt", b"caf\xe9".as_slice()),
        ] {
            let bad = change_set(&[(path, content)], &[]);
            assert!(
                tree_changes(&bad).is_err(),
                "{path} must be refused by the GitHub rules"
            );
        }
        // a deletion under the refused prefixes is refused too
        let bad = change_set(&[], &[".github/workflows/ci.yml"]);
        assert!(tree_changes(&bad).is_err());
        let bad = change_set(&[], &["src/.git/config"]);
        assert!(tree_changes(&bad).is_err());
        // legitimate names containing `git` but different are kept, and the
        // workflows rule stays root-anchored
        for path in [
            ".gitignore",
            "src/github/config.rs",
            "src/git/config",
            "src/.github/workflows/ci.yml",
        ] {
            let good = change_set(&[(path, b"x".as_slice())], &[]);
            assert!(
                tree_changes(&good).is_ok(),
                "{path} is a legitimate path: {:?}",
                tree_changes(&good)
            );
        }
        // an empty change-set is honest (ADR-0026 §3): zero tree changes
        let empty = change_set(&[], &[]);
        assert!(tree_changes(&empty).expect("empty is valid").is_empty());
    }

    #[test]
    fn the_title_is_bounded_utf8_safely() {
        // at the bound: unchanged
        let at = "t".repeat(TITLE_BOUND);
        assert_eq!(bound_title(&at), at);
        // over the bound: truncated with the visible note, within the bound
        let over = "t".repeat(TITLE_BOUND + 100);
        let bounded = bound_title(&over);
        assert!(bounded.chars().count() <= TITLE_BOUND);
        assert!(bounded.contains("truncated"), "{bounded}");
        // multi-byte chars at the boundary: no panic, char-safe
        let multibyte = "é".repeat(TITLE_BOUND + 10);
        let bounded = bound_title(&multibyte);
        assert!(bounded.chars().count() <= TITLE_BOUND);
        assert!(bounded.contains("truncated"), "{bounded}");
        // a short title rides unchanged
        assert_eq!(bound_title("Implement the story"), "Implement the story");
    }
}
