//! The generic action wire (ADR-0023 §4): the command an orchestrator
//! publishes to a connector and the outcome the connector publishes back —
//! eventing's concern, beside the command envelopes. A connector compiles
//! against these types and never imports the orchestrator or its engine.
//!
//! The wire rides the connector-segment subjects
//! (`workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`, the
//! outcome on `…​.evt.completed` — see [`crate::command::connector_command_subject`]);
//! the confinement of who may publish them is the per-service exact NATS ACL
//! of the deployment, the guard's contract is `ConnectorAction` with any
//! verified publisher (ADR-0022 §6).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::SharedResult;
use crate::command::connector_command_subject;
use crate::subject::{Subject, Version};

/// The subject domain of the action wire (ADR-0022 §6).
const ACTION_DOMAIN: &str = "workflows";
/// The subject kind of the action wire.
const ACTION_KIND: &str = "action";
/// The invoke verb of the action wire.
const ACTION_INVOKE: &str = "invoke";
/// The completed event of the action wire.
const ACTION_COMPLETED: &str = "completed";

/// Builds the invoke command subject of one connector:
/// `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`
/// (ADR-0022 §6) — the exact subject the orchestrator publishes and the
/// connector's durable consumes; the connector segment keeps per-connector
/// streams, durables and ACLs exact.
///
/// # Errors
///
/// Returns an error when the connector id is not a valid subject segment
/// (`[a-z0-9_-]`, no wildcards — the [`Subject`] rules).
pub fn action_invoke_subject(
    connector: impl AsRef<str>,
    step_execution_id: Uuid,
) -> SharedResult<Subject> {
    connector_command_subject(
        ACTION_DOMAIN,
        Version::V0,
        ACTION_KIND,
        connector,
        step_execution_id.to_string(),
        ACTION_INVOKE,
    )
}

/// Builds the completed-outcome event subject of one connector:
/// `workflows.v0.action.<connector>.<step_execution_id>.evt.completed`
/// (ADR-0022 §6) — mirrored on the effects stream the waiting step reads.
///
/// # Errors
///
/// Returns an error when the connector id is not a valid subject segment
/// (`[a-z0-9_-]`, no wildcards — the [`Subject`] rules).
pub fn action_completed_subject(
    connector: impl AsRef<str>,
    step_execution_id: Uuid,
) -> SharedResult<Subject> {
    Subject::new(
        ACTION_DOMAIN,
        Version::V0,
        format!(
            "{ACTION_KIND}.{}.{step_execution_id}.evt.{ACTION_COMPLETED}",
            connector.as_ref()
        ),
    )
}

/// A deterministic connector call, as the definition data carries it: the
/// connector id, the operation on it, and free-form call parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActionSpec {
    /// The connector id — one exact subject segment (`[a-z0-9_-]`).
    pub connector: String,
    /// The operation on the connector, e.g. `post-message`.
    pub operation: String,
    /// Free-form call parameters.
    #[serde(default)]
    pub params: Value,
}

/// The action command: one step's call on a connector — the payload of
/// `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActionCommand {
    /// The step execution this command serves — the effect's idempotence
    /// key beside the envelope id.
    pub step_execution_id: Uuid,
    /// The execution the step belongs to.
    pub execution_id: String,
    /// The definition step id.
    pub step_id: String,
    /// The connector call.
    pub action: ActionSpec,
    /// The execution view when the step ran.
    pub context: Value,
}

/// The change-set bounds (ADR-0026 §3): at most 100 paths (changed plus
/// deleted), 512 KiB decoded per file, 2 MiB decoded in total. The producer
/// (the launcher's collect) enforces them; the consumer (a connector's
/// publish) re-validates with the same constants.
pub const CHANGE_SET_MAX_PATHS: usize = 100;
/// The per-file decoded bound of a change-set (ADR-0026 §3): 512 KiB.
pub const CHANGE_SET_MAX_FILE_BYTES: usize = 512 * 1024;
/// The total decoded bound of a change-set (ADR-0026 §3): 2 MiB.
pub const CHANGE_SET_MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Validates one change-set path (ADR-0026 §3): relative, no `..`
/// component, never under the `.aioverload/` workspace-metadata prefix.
///
/// # Errors
///
/// Returns the rule the path breaks.
pub fn validate_change_set_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("a change-set path must not be empty".to_string());
    }
    if std::path::Path::new(path).is_absolute() || path.starts_with('/') {
        return Err(format!("the change-set path `{path}` must be relative"));
    }
    for component in std::path::Path::new(path).components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(format!(
                    "the change-set path `{path}` escapes the workspace"
                ));
            }
            std::path::Component::Normal(part) if part == ".aioverload" => {
                return Err(format!(
                    "the change-set path `{path}` rides the `.aioverload/` workspace metadata"
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// One changed file of a change-set: its workspace-relative path and its
/// full new content, base64-encoded (ADR-0026 §3 — full files, never diffs;
/// text only, binaries are the consumer's deterministic error).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeSetFile {
    /// The workspace-relative path (validated by
    /// [`validate_change_set_path`]).
    pub path: String,
    /// The full file content, base64-encoded.
    pub content_base64: String,
}

/// The change-set artifact payload (kind `change-set`, ADR-0026 §3): the
/// files an implementation run changed or added, plus the paths it deleted —
/// the provider-neutral hand-off the launcher uploads to the object store
/// and a connector publishes from. It never rides a subject; the object
/// store carries it between the two boundaries, and both validate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeSet {
    /// The changed and added files, full content.
    #[serde(default)]
    pub files: Vec<ChangeSetFile>,
    /// The deleted paths.
    #[serde(default)]
    pub deletions: Vec<String>,
}

impl ChangeSet {
    /// Re-validates the whole change-set against the ADR-0026 §3 rules:
    /// path rules on every entry, no path listed twice (within `files`,
    /// within `deletions`, or in both), at most [`CHANGE_SET_MAX_PATHS`]
    /// paths, at most [`CHANGE_SET_MAX_FILE_BYTES`] decoded per file and
    /// [`CHANGE_SET_MAX_TOTAL_BYTES`] decoded in total. An empty change-set
    /// is valid (a run that changed nothing is honest).
    ///
    /// # Errors
    ///
    /// Returns the first rule the change-set breaks.
    pub fn validate(&self) -> Result<(), String> {
        if self.files.len() + self.deletions.len() > CHANGE_SET_MAX_PATHS {
            return Err(format!(
                "the change-set carries {} paths, over the {CHANGE_SET_MAX_PATHS} bound",
                self.files.len() + self.deletions.len()
            ));
        }
        let mut seen = std::collections::HashSet::new();
        let mut total = 0usize;
        for file in &self.files {
            validate_change_set_path(&file.path)?;
            if !seen.insert(file.path.as_str()) {
                return Err(format!("the change-set changes `{}` twice", file.path));
            }
            let decoded = base64_len(&file.content_base64)
                .ok_or_else(|| format!("the change-set file `{}` is not base64", file.path))?;
            if decoded > CHANGE_SET_MAX_FILE_BYTES {
                return Err(format!(
                    "the change-set file `{}` decodes to {decoded} bytes, over the {CHANGE_SET_MAX_FILE_BYTES} bound",
                    file.path
                ));
            }
            total += decoded;
        }
        for path in &self.deletions {
            validate_change_set_path(path)?;
            if !seen.insert(path.as_str()) {
                return Err(format!(
                    "the change-set lists `{path}` as both changed and deleted, or deletes it twice"
                ));
            }
        }
        if total > CHANGE_SET_MAX_TOTAL_BYTES {
            return Err(format!(
                "the change-set decodes to {total} bytes, over the {CHANGE_SET_MAX_TOTAL_BYTES} bound"
            ));
        }
        Ok(())
    }
}

/// The decoded length of a base64 string (the decode allocates — the
/// bound checks want the real length, not an estimate), `None` when the
/// input is not valid standard base64.
fn base64_len(encoded: &str) -> Option<usize> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .map(|bytes| bytes.len())
}

/// Whether the effect ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    /// The effect executed.
    Success,
    /// The effect failed deterministically (no engine retry).
    Error,
}

/// The outcome of an effect command: mirrored on the correlated outcome
/// event the waiting step reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EffectOutcome {
    /// Success or deterministic error.
    pub status: EffectStatus,
    /// The effect's result data.
    pub result: Value,
    /// Why it failed, when it did.
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::SubjectFilter;

    #[test]
    fn the_change_set_round_trips_and_an_empty_one_is_valid() -> crate::SharedResult<()> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let change_set = ChangeSet {
            files: vec![
                ChangeSetFile {
                    path: "src/foo.rs".to_string(),
                    content_base64: engine.encode(b"fn foo() {}\n"),
                },
                ChangeSetFile {
                    path: "src/new.rs".to_string(),
                    content_base64: engine.encode(b"fn new() {}\n"),
                },
            ],
            deletions: vec!["src/old.rs".to_string()],
        };
        let text = serde_json::to_string(&change_set)?;
        let back: ChangeSet = serde_json::from_str(&text)?;
        assert_eq!(change_set, back);
        change_set.validate().map_err(|e| format!("valid: {e}"))?;
        // an empty change-set is honest: a run that changed nothing
        ChangeSet {
            files: vec![],
            deletions: vec![],
        }
        .validate()
        .map_err(|e| format!("empty is valid: {e}"))?;
        Ok(())
    }

    #[test]
    fn the_change_set_path_rules_bite() {
        for good in ["src/foo.rs", "a", "deep/nested/path.txt", "with space.md"] {
            assert!(validate_change_set_path(good).is_ok(), "{good} is valid");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../escape",
            "src/../../escape",
            ".aioverload/changes.json",
            ".aioverload",
            "src/.aioverload/x",
        ] {
            assert!(
                validate_change_set_path(bad).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn the_change_set_bounds_bite() -> crate::SharedResult<()> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let file = |path: &str, bytes: usize| ChangeSetFile {
            path: path.to_string(),
            content_base64: engine.encode(vec![b'x'; bytes]),
        };
        // over 100 paths (changed + deleted together)
        let over_paths = ChangeSet {
            files: (0..60).map(|i| file(&format!("f{i}"), 1)).collect(),
            deletions: (0..41).map(|i| format!("d{i}")).collect(),
        };
        assert!(
            over_paths.validate().is_err(),
            "101 paths are over the bound"
        );
        let at_paths = ChangeSet {
            files: (0..60).map(|i| file(&format!("f{i}"), 1)).collect(),
            deletions: (0..40).map(|i| format!("d{i}")).collect(),
        };
        at_paths
            .validate()
            .map_err(|e| format!("100 paths fit: {e}"))?;
        // an oversize file
        let oversize = ChangeSet {
            files: vec![file("big.bin", CHANGE_SET_MAX_FILE_BYTES + 1)],
            deletions: vec![],
        };
        assert!(oversize.validate().is_err(), "an oversize file is refused");
        // over the decoded total
        let over_total = ChangeSet {
            files: (0..5)
                .map(|i| file(&format!("part{i}"), CHANGE_SET_MAX_FILE_BYTES - 100 * 1024))
                .collect(),
            deletions: vec![],
        };
        assert!(
            over_total.validate().is_err(),
            "the decoded total is bounded"
        );
        // invalid base64 is a validation error, never a panic
        let corrupt = ChangeSet {
            files: vec![ChangeSetFile {
                path: "x".to_string(),
                content_base64: "not base64 !!!".to_string(),
            }],
            deletions: vec![],
        };
        assert!(corrupt.validate().is_err());
        // a deletion path follows the same rules
        let bad_deletion = ChangeSet {
            files: vec![],
            deletions: vec!["../gone".to_string()],
        };
        assert!(bad_deletion.validate().is_err());
        Ok(())
    }

    #[test]
    fn the_change_set_rejects_duplicates() -> crate::SharedResult<()> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let file = |path: &str| ChangeSetFile {
            path: path.to_string(),
            content_base64: engine.encode(b"x"),
        };
        // a duplicate within files
        let dup_files = ChangeSet {
            files: vec![file("src/a.rs"), file("src/a.rs")],
            deletions: vec![],
        };
        assert!(
            dup_files.validate().is_err(),
            "a path changed twice is refused"
        );
        // a duplicate within deletions
        let dup_deletions = ChangeSet {
            files: vec![],
            deletions: vec!["src/a.rs".to_string(), "src/a.rs".to_string()],
        };
        assert!(
            dup_deletions.validate().is_err(),
            "a path deleted twice is refused"
        );
        // a path both changed and deleted
        let both = ChangeSet {
            files: vec![file("src/a.rs")],
            deletions: vec!["src/a.rs".to_string()],
        };
        assert!(
            both.validate().is_err(),
            "a path changed and deleted is refused"
        );
        // distinct paths across both halves stay valid
        let distinct = ChangeSet {
            files: vec![file("src/a.rs")],
            deletions: vec!["src/b.rs".to_string()],
        };
        distinct.validate().map_err(|e| format!("valid: {e}"))?;
        Ok(())
    }

    #[test]
    fn the_wire_round_trips() -> crate::SharedResult<()> {
        let command = ActionCommand {
            step_execution_id: Uuid::now_v7(),
            execution_id: Uuid::now_v7().to_string(),
            step_id: "comment".to_string(),
            action: ActionSpec {
                connector: "acme".to_string(),
                operation: "issue.comment".to_string(),
                params: serde_json::json!({ "body": "hello" }),
            },
            context: serde_json::json!({ "input": {} }),
        };
        let text = serde_json::to_string(&command)?;
        let back: ActionCommand = serde_json::from_str(&text)?;
        assert_eq!(command, back);
        let outcome = EffectOutcome {
            status: EffectStatus::Success,
            result: serde_json::json!({ "id": 1 }),
            error: None,
        };
        let text = serde_json::to_string(&outcome)?;
        assert!(text.contains("\"status\":\"success\""), "{text}");
        let back: EffectOutcome = serde_json::from_str(&text)?;
        assert_eq!(outcome, back);
        Ok(())
    }

    #[test]
    fn the_action_subjects_are_exact_and_the_filters_match_them() -> crate::SharedResult<()> {
        let seid = Uuid::now_v7();
        let invoke = action_invoke_subject("github", seid)?;
        assert_eq!(
            invoke.to_string(),
            format!("workflows.v0.action.github.{seid}.cmd.invoke")
        );
        let completed = action_completed_subject("github", seid)?;
        assert_eq!(
            completed.to_string(),
            format!("workflows.v0.action.github.{seid}.evt.completed")
        );

        // The connector's exact command stream filter (ADR-0022 §6) matches
        // its own invoke and nothing else's.
        let github_cmd = SubjectFilter::new("workflows.v0.action.github.*.cmd.>")?;
        assert!(github_cmd.matches(&invoke));
        let gitlab_invoke = action_invoke_subject("gitlab", seid)?;
        assert!(
            !github_cmd.matches(&gitlab_invoke),
            "another connector's command never matches"
        );

        // The effects stream filter matches every connector's outcome and
        // no command.
        let effects = SubjectFilter::new("workflows.v0.action.*.*.evt.completed")?;
        assert!(effects.matches(&completed));
        assert!(effects.matches(&action_completed_subject("gitlab", seid)?));
        assert!(!effects.matches(&invoke), "a command is not an outcome");
        assert!(
            !effects.matches(&action_invoke_subject("github", seid)?),
            "no wildcard ambiguity between the cmd and evt namespaces"
        );

        // Wildcards are refused in the connector segment: no ambiguous wire.
        assert!(action_invoke_subject("git*hub", seid).is_err());
        assert!(action_completed_subject(">", seid).is_err());
        assert!(action_invoke_subject("", seid).is_err());
        Ok(())
    }
}
