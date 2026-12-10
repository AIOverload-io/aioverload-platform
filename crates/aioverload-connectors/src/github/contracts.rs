//! The connector's committed contracts (ADR-0022 §6, §10): the Cedar
//! schema and baseline generated from the action command contract, the
//! command document of the action face, and the OpenAPI document of the
//! public webhook ingress. All committed under `contracts/github/` with
//! drift tests — regenerate with `UPDATE_CONTRACTS=1 cargo test`.

use aioverload_shared::SharedResult;

use crate::github::actions;

/// Where the committed Cedar schema lives, relative to the workspace root.
pub const CEDAR_SCHEMA_PATH: &str = "contracts/github/cedar/schema.json";
/// Where the committed Cedar baseline lives.
pub const CEDAR_BASELINE_PATH: &str = "contracts/github/cedar/baseline.cedar";
/// Where the committed command document lives.
pub const COMMANDS_PATH: &str = "contracts/github/commands.json";
/// Where the committed OpenAPI document lives.
pub const OPENAPI_PATH: &str = "contracts/github/openapi.json";

/// The action command contract in iam's route-contract shape — the data
/// iam's policy generator turns into the Cedar schema and baseline.
fn route_contracts() -> Vec<aioverload_iam::guard::RouteContract> {
    actions::action_contracts()
        .iter()
        .map(|contract| aioverload_iam::guard::RouteContract {
            method: "NATS".to_string(),
            path: contract
                .filter()
                .expect("the contract filter builds")
                .to_string(),
            operation_id: contract.action.clone(),
            action: contract.action.clone(),
            resource: aioverload_iam::guard::ResourceSpec {
                kind: contract.resource_kind.clone(),
                selector: aioverload_iam::guard::ResourceSelector::Literal {
                    id: "subject".to_string(),
                },
            },
            access: aioverload_iam::guard::Access::SignedIn,
            who: aioverload_iam::guard::Who {
                roles: contract.who.roles.clone(),
                self_resource: false,
                owner: contract.who.owner,
                members: contract.who.members,
            },
        })
        .collect()
}

/// The generated Cedar schema and baseline of the connector's contracts.
///
/// # Errors
///
/// Returns an error when a contract is malformed — a boot-time bug.
pub fn generated_cedar() -> SharedResult<aioverload_iam::policy_gen::GeneratedContracts> {
    aioverload_iam::policy_gen::generate(&route_contracts())
}

/// The committed Cedar schema and baseline, loaded for the guard.
///
/// # Errors
///
/// Returns an error when a committed document is malformed.
pub fn committed_cedar()
-> SharedResult<(serde_json::Value, Vec<aioverload_iam::policy::PolicyText>)> {
    let generated = generated_cedar()?;
    Ok((generated.schema, generated.policies))
}

/// The committed command document of the action face: the stream, the
/// durable, the timing budget and the one command with its contract.
#[must_use]
pub fn command_document() -> serde_json::Value {
    let commands: Vec<serde_json::Value> = actions::action_contracts()
        .iter()
        .map(|contract| {
            serde_json::json!({
                "subject_filter": contract.filter().map(|f| f.to_string()).unwrap_or_default(),
                "verb": contract.verb,
                "connector": contract.connector,
                "action": contract.action,
                "resource_kind": contract.resource_kind,
                "who": contract.who,
                "who_note": "any verified publisher — the guard authenticates the proof, authorizes against the committed baseline, audits every decision and journals idempotence; the confinement of who may publish the subject is the per-service exact NATS ACL of the operator-mode deployment (ADR-0022 §6).",
                "payload_schema": schemars::schema_for!(aioverload_events::action::ActionCommand),
            })
        })
        .collect();
    serde_json::json!({
        "service": crate::github::SERVICE,
        "domain": "workflows",
        "version": "v0",
        "stream": {
            "name": actions::ACTION_STREAM,
            "retention": "workqueue",
            "subjects": [actions::ACTION_STREAM_SUBJECT],
            "durable": actions::ACTION_DURABLE,
            "ack_wait_ms": crate::consumer::Timing::default().ack_wait.as_millis(),
        },
        "journal": {
            "table": "connector_command_journal",
            "lease_secs": crate::store::JOURNAL_LEASE.as_secs(),
        },
        "handler": {
            "hold_secs": crate::consumer::Timing::default().hold.as_secs(),
            "max_short_retry_after_secs": crate::consumer::Timing::default().max_retry_after.as_secs(),
            "operations": [
                {
                    "operation": crate::github::ACTION_ISSUE_COMMENT,
                    "body_bound_chars": 65_536,
                    "marker": "<!-- aioverload:effect:<step_execution_id> -->",
                    "marker_search": "newest-first, per_page=100, at most 3 pages",
                },
                {
                    "operation": crate::github::ACTION_REPO_SNAPSHOT,
                    "output": "{base_sha, snapshot_key, snapshot_sha256, size_bytes}",
                    "snapshot_prefix": crate::github::snapshot::SNAPSHOT_PREFIX,
                    "max_compressed_bytes": crate::github::snapshot::SNAPSHOT_MAX_COMPRESSED,
                    "max_decompressed_bytes": crate::github::snapshot::SNAPSHOT_MAX_DECOMPRESSED,
                    "max_entries": crate::github::snapshot::SNAPSHOT_MAX_ENTRIES,
                    "archive_rules": "the GitHub top-level prefix is stripped (one root); regular files and directories only; absolute paths, `..`, symlinks/hardlinks/devices and a root `.aioverload` are deterministic errors; the repackaged tar.gz is canonicalized and stored content-addressed",
                },
                {
                    "operation": crate::github::ACTION_PULL_REQUEST_PUBLISH,
                    "output": "{provider, url, number, branch, base_sha, adopted}",
                    "branch": "aioverload/change-<step_execution_id>",
                    "change_set_prefix": "<objects.change_set_prefix>/runs/",
                    "change_set_bounds": "100 paths, 512 KiB per file, 2 MiB decoded total; a `.git` component at any depth (ASCII case-insensitive) and root `.github/workflows/**` refused; text content only",
                    "api_calls": "get commit, create tree, create commit, create ref, pull-request head search, pull-request create — never an update-ref, never a force; a 422 ref create adopts the existing ref only when it points at the same commit; a found head pull request is adopted",
                },
            ],
        },
        "outcome": {
            "subject_pattern": "workflows.v0.action.github.<step_execution_id>.evt.completed",
            "stream": "WORKFLOWS_EFFECTS",
        },
        "commands": commands,
    })
}

/// The committed OpenAPI document of the public webhook ingress — a vendor
/// boundary outside the IAM guard, HMAC-authenticated.
#[must_use]
pub fn openapi_document() -> serde_json::Value {
    serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "aioverload github-connector webhook ingress",
            "version": "0.1.0",
            "description": "The public vendor boundary of the github connector (ADR-0022 §4, ADR-0035 §6, ADR-0036): exactly one job — verify the HMAC-SHA256 of the raw body against X-Hub-Signature-256, then map an import-family delivery (issues.opened/edited/closed/reopened on an opted-in catalog repository) to the guarded workitems import command. Every other delivery is ignored. Outside the IAM guard; GitHub holds no PASETO. GitHub does not automatically redeliver after a 502/timeout — re-delivery is manual or a new family event.",
        },
        "paths": {
            "/webhooks/github": {
                "post": {
                    "operationId": "github.webhook.receive",
                    "summary": "Receive one GitHub webhook delivery",
                    "security": [],
                    "parameters": [
                        { "name": "X-GitHub-Delivery", "in": "header", "required": true, "schema": { "type": "string" }, "description": "The delivery id — stable across redeliveries; the replay protection rides it." },
                        { "name": "X-GitHub-Event", "in": "header", "required": true, "schema": { "type": "string" } },
                        { "name": "X-Hub-Signature-256", "in": "header", "required": true, "schema": { "type": "string" }, "description": "sha256=<hex HMAC-SHA256 of the raw body with the webhook secret>." },
                    ],
                    "responses": {
                        "200": { "description": "ping, or a redelivery of a terminally ledgered delivery" },
                        "202": { "description": "filtered out (ignored) or durably accepted (the import command's PublishAck arrived — never a business outcome)" },
                        "400": { "description": "malformed JSON after a valid signature, or a missing delivery id" },
                        "401": { "description": "missing or invalid signature" },
                        "413": { "description": "the raw body exceeds 1 MiB" },
                        "502": { "description": "the import publish failed, or the delivery failure could not be ledgered; GitHub marks the delivery failed (no automatic redelivery)" },
                    },
                },
            },
            "/healthz": {
                "get": {
                    "operationId": "github.healthz",
                    "summary": "The health probe",
                    "security": [],
                    "responses": { "200": { "description": "ok" } },
                },
            },
        },
    })
}

/// Writes every committed contract document — the `UPDATE_CONTRACTS=1`
/// path of the drift tests.
///
/// # Errors
///
/// Returns an error when a document cannot be rendered or written.
pub fn write_committed(workspace_root: &std::path::Path) -> SharedResult<()> {
    let generated = generated_cedar()?;
    let cedar_dir = workspace_root.join("contracts/github/cedar");
    std::fs::create_dir_all(&cedar_dir)
        .map_err(|e| format!("creating {} failed: {e}", cedar_dir.display()))?;
    std::fs::write(
        workspace_root.join(CEDAR_SCHEMA_PATH),
        serde_json::to_string_pretty(&generated.schema)? + "\n",
    )
    .map_err(|e| format!("writing the Cedar schema failed: {e}"))?;
    std::fs::write(
        workspace_root.join(CEDAR_BASELINE_PATH),
        aioverload_iam::policy_gen::render_baseline(&generated.policies),
    )
    .map_err(|e| format!("writing the Cedar baseline failed: {e}"))?;
    std::fs::write(
        workspace_root.join(COMMANDS_PATH),
        serde_json::to_string_pretty(&command_document())? + "\n",
    )
    .map_err(|e| format!("writing the command document failed: {e}"))?;
    std::fs::write(
        workspace_root.join(OPENAPI_PATH),
        serde_json::to_string_pretty(&openapi_document())? + "\n",
    )
    .map_err(|e| format!("writing the OpenAPI document failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed contract documents live under `contracts/github/`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_contracts_match_the_code() -> SharedResult<()> {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            write_committed(&root)?;
            return Ok(());
        }
        let generated = generated_cedar()?;
        let committed_schema: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(CEDAR_SCHEMA_PATH)).map_err(|e| {
                format!("{CEDAR_SCHEMA_PATH} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test")
            })?,
        )?;
        assert_eq!(
            committed_schema, generated.schema,
            "the committed Cedar schema drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        let committed_baseline = std::fs::read_to_string(root.join(CEDAR_BASELINE_PATH)).map_err(|e| {
            format!("{CEDAR_BASELINE_PATH} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test")
        })?;
        assert_eq!(
            committed_baseline,
            aioverload_iam::policy_gen::render_baseline(&generated.policies),
            "the committed Cedar baseline drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        let committed_commands = std::fs::read_to_string(root.join(COMMANDS_PATH)).map_err(|e| {
            format!("{COMMANDS_PATH} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test")
        })?;
        assert_eq!(
            committed_commands,
            serde_json::to_string_pretty(&command_document())? + "\n",
            "the committed command document drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        let committed_openapi = std::fs::read_to_string(root.join(OPENAPI_PATH)).map_err(|e| {
            format!(
                "{OPENAPI_PATH} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test"
            )
        })?;
        assert_eq!(
            committed_openapi,
            serde_json::to_string_pretty(&openapi_document())? + "\n",
            "the committed OpenAPI document drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }
}
