//! The ConnectorManifest as committed data (ADR-0022 §10, ADR-0023 §5,
//! ADR-0026 §4, ADR-0035 §6): the github connector declares its id,
//! version, roles, configuration, credential *references* (env names,
//! never values), its one triage trigger, its import trigger family and
//! its three actions. The committed document lives at
//! `contracts/github/manifest.json` and is validated at boot — the manifest
//! is data, not code.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::SharedResult;

/// Where the committed manifest lives, relative to the workspace root.
pub const MANIFEST_PATH: &str = "contracts/github/manifest.json";

/// A connector's declared roles (ADR-0018 §4). The github connector ships
/// `trigger` and `action` only — no `agent-tool`: no agent ever sees a
/// connector credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorRole {
    /// Maps verified external deliveries to idempotent start commands.
    Trigger,
    /// Executes deterministic action commands.
    Action,
}

/// A credential the connector needs, by *reference*: the env name carrying
/// it, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CredentialRef {
    /// What the credential is for, e.g. `github-app-private-key`.
    pub name: String,
    /// The env variable carrying the secret (prefix `GITHUB_CONNECTOR_` —
    /// never `GITHUB_`, which collides with GitHub Actions' own variables).
    pub env: String,
}

/// The one trigger the connector ships: the `issues` webhook event, action
/// `labeled`, with `payload.label.name == <triage_label>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriggerDecl {
    /// The webhook event, e.g. `issues`.
    pub event: String,
    /// The event action, e.g. `labeled`.
    pub action: String,
    /// The configuration key holding the label name that arms the trigger.
    pub label_config: String,
}

/// The import trigger family (ADR-0035 §6): the four issue events mapped to
/// the guarded workitems import command, per catalog repository that opts
/// in. Declared as data beside the triage trigger — the families are
/// independent mappings of disjoint event actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportTriggerDecl {
    /// The webhook event, `issues`.
    pub event: String,
    /// The event actions of the family.
    pub actions: Vec<String>,
    /// The per-repository configuration flag that opts in (default false).
    pub opt_in: String,
    /// The guarded command subject the family drives (the item id is the
    /// deterministic external-item derivation).
    pub command: String,
}

/// One action the connector ships.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionDecl {
    /// The operation id, e.g. `issue.comment`.
    pub operation: String,
    /// What the operation does, in one line.
    pub description: String,
}

/// The ConnectorManifest: committed data, schemars-validated at boot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectorManifest {
    /// The connector id — the exact subject segment of its action commands.
    pub id: String,
    /// The manifest version.
    pub version: u32,
    /// The roles the connector plays.
    pub roles: Vec<ConnectorRole>,
    /// The configuration the connector requires (names, not values).
    pub configuration: Vec<String>,
    /// The credentials the connector needs, by env reference.
    pub credentials: Vec<CredentialRef>,
    /// The one trigger.
    pub trigger: TriggerDecl,
    /// The import trigger family (ADR-0035 §6).
    pub import_trigger: ImportTriggerDecl,
    /// The actions the connector ships.
    pub actions: Vec<ActionDecl>,
}

impl ConnectorManifest {
    /// The github connector's manifest — the data the committed document
    /// serializes.
    #[must_use]
    pub fn github() -> Self {
        ConnectorManifest {
            id: crate::github::CONNECTOR.to_string(),
            version: 1,
            roles: vec![ConnectorRole::Trigger, ConnectorRole::Action],
            configuration: vec![
                "github.app_id".to_string(),
                "github.installations".to_string(),
                "github.triage_label".to_string(),
                "github.api_base".to_string(),
                "github.repositories".to_string(),
                "objects.s3".to_string(),
                "objects.change_set_prefix".to_string(),
                "workflow.name".to_string(),
                "workflow.version".to_string(),
            ],
            credentials: vec![
                CredentialRef {
                    name: "github-app-private-key".to_string(),
                    env: "GITHUB_CONNECTOR_GITHUB__PRIVATE_KEY".to_string(),
                },
                CredentialRef {
                    name: "github-webhook-secret".to_string(),
                    env: "GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET".to_string(),
                },
                CredentialRef {
                    name: "iam-service-token".to_string(),
                    env: "GITHUB_CONNECTOR_IAM__SERVICE_TOKEN".to_string(),
                },
                CredentialRef {
                    name: "object-store-access-key".to_string(),
                    env: "GITHUB_CONNECTOR_OBJECTS__S3__ACCESS_KEY_ID".to_string(),
                },
                CredentialRef {
                    name: "object-store-secret-key".to_string(),
                    env: "GITHUB_CONNECTOR_OBJECTS__S3__SECRET_ACCESS_KEY".to_string(),
                },
            ],
            trigger: TriggerDecl {
                event: "issues".to_string(),
                action: "labeled".to_string(),
                label_config: "github.triage_label".to_string(),
            },
            import_trigger: ImportTriggerDecl {
                event: "issues".to_string(),
                actions: crate::github::import::IMPORT_ACTIONS
                    .iter()
                    .map(|action| action.to_string())
                    .collect(),
                opt_in: "github.repositories.<key>.import_issues".to_string(),
                command: "workitems.v0.item.<id>.cmd.import_external".to_string(),
            },
            actions: vec![
                ActionDecl {
                    operation: crate::github::ACTION_ISSUE_COMMENT.to_string(),
                    description:
                        "Create one comment on the issue, deduplicated by the effect marker."
                            .to_string(),
                },
                ActionDecl {
                    operation: crate::github::ACTION_REPO_SNAPSHOT.to_string(),
                    description: "Download the catalog repository at its base branch's exact SHA, validate and repackage the archive, and store it content-addressed for the launcher seed (ADR-0026 §3)."
                        .to_string(),
                },
                ActionDecl {
                    operation: crate::github::ACTION_PULL_REQUEST_PUBLISH.to_string(),
                    description: "Publish a validated change-set as one deterministic branch, commit and pull request over the Git Data API — adoption on re-execution, never a force-push (ADR-0026 §3, §5)."
                        .to_string(),
                },
            ],
        }
    }

    /// Validates the manifest at boot: the id is the connector's subject
    /// segment, the roles are exactly trigger and action, the actions are
    /// exactly the shipped three, the import trigger family is exactly the
    /// shipped four events, and every credential env name carries the
    /// connector prefix.
    ///
    /// # Errors
    ///
    /// Returns the first violation found.
    pub fn validate(&self) -> SharedResult<()> {
        if self.id != crate::github::CONNECTOR {
            return Err(format!(
                "the manifest id `{}` is not `{}`",
                self.id,
                crate::github::CONNECTOR
            )
            .into());
        }
        if self.roles != [ConnectorRole::Trigger, ConnectorRole::Action] {
            return Err("the manifest roles are exactly [trigger, action] — no agent-tool".into());
        }
        if self.import_trigger.event != "issues"
            || self.import_trigger.actions
                != crate::github::import::IMPORT_ACTIONS
                    .iter()
                    .map(|action| action.to_string())
                    .collect::<Vec<_>>()
        {
            return Err(
                "the manifest import trigger family is exactly issues.opened/edited/closed/reopened"
                    .into(),
            );
        }
        let operations: Vec<&str> = self
            .actions
            .iter()
            .map(|action| action.operation.as_str())
            .collect();
        if operations
            != [
                crate::github::ACTION_ISSUE_COMMENT,
                crate::github::ACTION_REPO_SNAPSHOT,
                crate::github::ACTION_PULL_REQUEST_PUBLISH,
            ]
        {
            return Err(format!(
                "the manifest actions are exactly the shipped three, found {operations:?}"
            )
            .into());
        }
        for credential in &self.credentials {
            if !credential.env.starts_with("GITHUB_CONNECTOR_") {
                return Err(format!(
                    "the credential `{}` env `{}` misses the GITHUB_CONNECTOR_ prefix",
                    credential.name, credential.env
                )
                .into());
            }
        }
        Ok(())
    }
}

/// The committed manifest document, pretty-printed.
///
/// # Errors
///
/// Returns the serialization error.
pub fn manifest_document() -> SharedResult<String> {
    Ok(serde_json::to_string_pretty(&ConnectorManifest::github())? + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed manifest lives at `contracts/github/manifest.json`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_manifest_matches_the_code() -> SharedResult<()> {
        let document = manifest_document()?;
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_PATH);
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("creating {} failed: {e}", parent.display()))?;
            }
            std::fs::write(&path, &document)
                .map_err(|e| format!("writing {} failed: {e}", path.display()))?;
            return Ok(());
        }
        let committed = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                path.display()
            )
        })?;
        assert_eq!(
            committed, document,
            "the committed manifest drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }

    #[test]
    fn the_manifest_validates() -> SharedResult<()> {
        ConnectorManifest::github().validate()?;
        let mut bad = ConnectorManifest::github();
        bad.credentials[0].env = "GITHUB_PRIVATE_KEY".to_string();
        assert!(bad.validate().is_err(), "a GITHUB_ env name is rejected");
        Ok(())
    }
}
