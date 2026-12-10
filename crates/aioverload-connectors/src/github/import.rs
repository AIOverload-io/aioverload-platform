//! The github import trigger family's vendor half (ADR-0035 §6, R2): the
//! four issue events — `issues.opened` / `edited` / `closed` / `reopened`
//! — mapped to the provider-neutral `ExternalWorkItemUpsert` payload the
//! guarded workitems command carries. The family is the connector's one
//! trigger family (ADR-0036): `labeled` / `unlabeled` are NEVER import
//! triggers — they are ignored like every non-family delivery — so a
//! label-only change drifts the imported labels until the next family
//! event — documented, accepted.
//!
//! The mapping is pure and total: a payload missing the coordinates the
//! upsert needs is a deterministic error (the ingress answers 400), never
//! a panic and never a partial command. Bounds the committed workitems
//! schema owns (title length, label count, …) are NOT re-enforced here —
//! the service validates and its journaled refusal is the honest record;
//! the connector checks only that the identity and freshness fields exist
//! in the shape the derivation and the schema require.

use serde_json::{Value, json};

/// The provider tag of every github import (ADR-0033 §4): the connector
/// segment, provider-neutral by contract.
pub const PROVIDER: &str = "github";

/// The import trigger family's event actions (ADR-0035 §6) — exactly
/// these, on an opted-in catalog repository only.
pub const IMPORT_ACTIONS: [&str; 4] = ["opened", "edited", "closed", "reopened"];

/// Whether one webhook event/action pair belongs to the import trigger
/// family. The installation match and the per-repository opt-in are the
/// caller's checks; `labeled` / `unlabeled` and every other action are
/// never import triggers.
#[must_use]
pub fn is_import_action(event: &str, action: Option<&str>) -> bool {
    event == "issues" && action.is_some_and(|action| IMPORT_ACTIONS.contains(&action))
}

/// Maps one import-family delivery to the `ExternalWorkItemUpsert` payload
/// (the committed workitems schema): the external identity is the issue's
/// stable provider id AS A STRING (never a JSON number — the number is
/// display, the id is identity), the repository key is the catalog key the
/// ingress resolved, and the event names the delivery's action. `null`
/// bodies become the empty description; labels accept GitHub's object form
/// and the legacy string form.
///
/// # Errors
///
/// Returns the first missing or malformed coordinate — a deterministic
/// refusal, never a panic.
pub fn build_upsert(repository_key: &str, action: &str, payload: &Value) -> Result<Value, String> {
    if !IMPORT_ACTIONS.contains(&action) {
        return Err(format!("the action `{action}` is not an import trigger"));
    }
    let issue = &payload["issue"];
    let external_id = issue["id"]
        .as_u64()
        .ok_or("the delivery carries no issue id")?;
    let external_number = issue["number"]
        .as_u64()
        .ok_or("the delivery carries no issue number")?;
    let url = issue["html_url"]
        .as_str()
        .filter(|url| !url.is_empty())
        .ok_or("the delivery carries no issue URL")?;
    let title = issue["title"]
        .as_str()
        .filter(|title| !title.trim().is_empty())
        .ok_or("the delivery carries no issue title")?;
    let updated_at = issue["updated_at"]
        .as_str()
        .ok_or("the delivery carries no issue updated_at")?;
    chrono::DateTime::parse_from_rfc3339(updated_at)
        .map_err(|_| "the delivery's issue updated_at is not an RFC 3339 timestamp".to_string())?;
    let description = issue["body"].as_str().unwrap_or_default();
    let mut labels = Vec::new();
    if let Some(entries) = issue["labels"].as_array() {
        for label in entries {
            // GitHub's webhook shape is the object; the bare string is the
            // legacy API form — anything else is malformed
            let name = label
                .as_str()
                .or_else(|| label["name"].as_str())
                .ok_or("a delivery label is neither a string nor a named object")?;
            labels.push(name);
        }
    }
    Ok(json!({
        "provider": PROVIDER,
        "repository_key": repository_key,
        "external_id": external_id.to_string(),
        "external_number": external_number.to_string(),
        "url": url,
        "labels": labels,
        "external_updated_at": updated_at,
        "title": title,
        "description": description,
        "event": action,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One full issues delivery, the shape the mapping consumes.
    fn delivery(action: &str) -> Value {
        json!({
            "action": action,
            "installation": { "id": 42 },
            "repository": { "id": 7, "full_name": "octo/platform" },
            "issue": {
                "id": 12345,
                "number": 42,
                "title": "The flaky test",
                "body": "It fails one run in five.",
                "html_url": "https://github.invalid/octo/platform/issues/42",
                "updated_at": "2026-12-10T09:30:00Z",
                "labels": [ { "name": "bug" }, "triage" ],
            },
        })
    }

    #[test]
    fn the_family_is_exactly_the_four_actions() {
        for action in ["opened", "edited", "closed", "reopened"] {
            assert!(is_import_action("issues", Some(action)), "{action}");
        }
        for action in ["labeled", "unlabeled", "assigned", "deleted"] {
            assert!(!is_import_action("issues", Some(action)), "{action}");
        }
        assert!(!is_import_action("issues", None));
        assert!(!is_import_action("pull_request", Some("opened")));
    }

    #[test]
    fn the_mapping_carries_the_contract_fields() {
        for action in IMPORT_ACTIONS {
            let upsert = build_upsert("platform", action, &delivery(action)).expect("the mapping");
            assert_eq!(upsert["provider"], "github");
            assert_eq!(upsert["repository_key"], "platform");
            // the stable provider id is a STRING, never a JSON number
            assert_eq!(upsert["external_id"], "12345");
            assert!(upsert["external_id"].is_string());
            assert_eq!(upsert["external_number"], "42");
            assert_eq!(
                upsert["url"],
                "https://github.invalid/octo/platform/issues/42"
            );
            assert_eq!(upsert["labels"], json!(["bug", "triage"]));
            assert_eq!(upsert["external_updated_at"], "2026-12-10T09:30:00Z");
            assert_eq!(upsert["title"], "The flaky test");
            assert_eq!(upsert["description"], "It fails one run in five.");
            assert_eq!(upsert["event"], action);
            // exactly the committed schema's fields — nothing else rides
            let object = upsert.as_object().expect("an object");
            let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "description",
                    "event",
                    "external_id",
                    "external_number",
                    "external_updated_at",
                    "labels",
                    "provider",
                    "repository_key",
                    "title",
                    "url"
                ]
            );
        }
    }

    #[test]
    fn a_null_body_maps_to_the_empty_description() {
        let mut payload = delivery("opened");
        payload["issue"]["body"] = Value::Null;
        let upsert = build_upsert("platform", "opened", &payload).expect("the mapping");
        assert_eq!(upsert["description"], "");
    }

    #[test]
    fn a_malformed_delivery_fails_deterministically() {
        let cases: [(&str, Value); 7] = [
            ("no issue id", {
                let mut payload = delivery("opened");
                payload["issue"]["id"] = Value::Null;
                payload
            }),
            ("a non-numeric issue id", {
                let mut payload = delivery("opened");
                payload["issue"]["id"] = json!("12345");
                payload
            }),
            ("no issue number", {
                let mut payload = delivery("opened");
                payload["issue"]["number"] = Value::Null;
                payload
            }),
            ("no URL", {
                let mut payload = delivery("opened");
                payload["issue"]["html_url"] = Value::Null;
                payload
            }),
            ("an empty title", {
                let mut payload = delivery("opened");
                payload["issue"]["title"] = json!("  ");
                payload
            }),
            ("no updated_at", {
                let mut payload = delivery("opened");
                payload["issue"]["updated_at"] = Value::Null;
                payload
            }),
            ("an unparseable updated_at", {
                let mut payload = delivery("opened");
                payload["issue"]["updated_at"] = json!("yesterday");
                payload
            }),
        ];
        for (name, payload) in cases {
            assert!(
                build_upsert("platform", "opened", &payload).is_err(),
                "{name} is refused"
            );
        }
        // a malformed label entry is refused, an unknown action is refused
        let mut payload = delivery("opened");
        payload["issue"]["labels"] = json!([42]);
        assert!(build_upsert("platform", "opened", &payload).is_err());
        assert!(build_upsert("platform", "labeled", &delivery("labeled")).is_err());
    }
}
