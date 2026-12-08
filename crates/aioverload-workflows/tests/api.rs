//! The HTTP face and the guard posture: publish/read definitions, start and
//! query executions, signal, cancel, and the deny-by-default behavior —
//! against the real service binary, real IAM and real Cedar.

mod support;

use serde_json::json;
use support::*;
use uuid::Uuid;

/// The admin API client for a stack.
async fn admin_api(stack: &Stack, service: &ServiceProc) -> Api {
    Api::new(&service.base, &stack.admin_token)
}

/// A small valid definition.
fn ping_definition(
    name: &str,
    version: u32,
) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(json!({
        "name": name,
        "version": version,
        "steps": [
            {
                "id": "ping",
                "kind": "action",
                "action": { "connector": "test", "operation": "ping", "params": {} }
            }
        ]
    }))
    .expect("the definition parses")
}

#[tokio::test(flavor = "multi_thread")]
async fn definitions_publish_read_and_immutability() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = admin_api(&stack, &service).await;

    // publish v1
    let definition = ping_definition("api-ping", 1);
    let published = match publish_definition(&admin, &definition).await {
        Ok(published) => published,
        Err(e) => {
            eprintln!("SERVICE LOGS:\n{}", service.logs());
            return Err(e);
        }
    };
    assert_eq!(published["name"], "api-ping");
    assert_eq!(published["version"], 1);
    assert!(published["sha256"].as_str().is_some());

    // read it back
    let (status, body) = admin.get("/v0/definitions/api-ping/1").await?;
    assert_eq!(status, 200);
    assert_eq!(body["definition"]["name"], "api-ping");

    // a duplicate version conflicts
    let (status, _) = admin
        .post_err("/v0/definitions", &json!({ "definition": definition }))
        .await?;
    assert_eq!(status, 409, "a published version is immutable");

    // the registry rejects UPDATE at the database level too
    let mutation = sqlx::query("UPDATE definitions SET spec = '{}'::jsonb WHERE name = 'api-ping'")
        .execute(&stack.pool)
        .await;
    assert!(mutation.is_err(), "published definitions reject UPDATE");

    // list shows it
    let (status, body) = admin.get("/v0/definitions").await?;
    assert_eq!(status, 200);
    assert!(
        body.as_array()
            .expect("a list")
            .iter()
            .any(|record| record["name"] == "api-ping")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_guard_denies_by_default() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = admin_api(&stack, &service).await;

    // no token: 401
    let status = admin.get_unauthenticated("/v0/definitions").await?;
    assert_eq!(status, 401, "no token is refused");

    // a non-admin cannot publish (org-admin only)
    let (alice_token, _) = stack.create_human("alice", "alice-password").await?;
    let alice = Api::new(&service.base, &alice_token);
    let (status, _) = alice
        .post_err(
            "/v0/definitions",
            &json!({ "definition": ping_definition("api-denied", 1) }),
        )
        .await?;
    assert_eq!(status, 403, "publishing is administrative");
    let denials = stack
        .audit_entries("workflows.definitions.publish", {
            let (_, alice_id) = stack
                .exchange(json!({ "username": "alice", "password": "alice-password" }))
                .await?;
            alice_id
        })
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the denial is audited"
    );

    // an undeclared route is denied (the guard's deny-by-default)
    let (status, _) = admin.get("/v0/undeclared").await?;
    assert_eq!(status, 403, "an undeclared route is denied");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn executions_start_replay_conflict_and_ownership() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = admin_api(&stack, &service).await;
    let (alice_token, alice_id) = stack.create_human("alice", "alice-password").await?;
    let (mallory_token, _) = stack.create_human("mallory", "mallory-password").await?;
    let alice = Api::new(&service.base, &alice_token);
    let mallory = Api::new(&service.base, &mallory_token);

    publish_definition(&admin, &ping_definition("api-exec", 1)).await?;

    // alice starts an execution
    let execution_id = Uuid::now_v7().to_string();
    let started =
        start_execution(&alice, "api-exec", 1, Some(&execution_id), json!({}), None).await?;
    assert_eq!(started["execution_id"], execution_id);
    assert_eq!(started["replayed"], false);

    // a replay with the same content is idempotent
    let replayed =
        start_execution(&alice, "api-exec", 1, Some(&execution_id), json!({}), None).await?;
    assert_eq!(replayed["replayed"], true);

    // the same id with different content conflicts
    let (status, _) = alice
        .post_err(
            "/v0/executions",
            &json!({ "name": "api-exec", "version": 1, "execution_id": execution_id, "input": { "other": true } }),
        )
        .await?;
    assert_eq!(status, 409, "the id exists with different content");

    // the owner reads it; a stranger is denied; the admin reads it
    let (status, _) = alice.get(&format!("/v0/executions/{execution_id}")).await?;
    assert_eq!(status, 200, "the owner reads");
    let (status, _) = mallory
        .get(&format!("/v0/executions/{execution_id}"))
        .await?;
    assert_eq!(status, 403, "a stranger is denied");
    let (status, _) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
    assert_eq!(status, 200, "the org-admin reads");
    let allows = stack
        .audit_entries("workflows.executions.get", alice_id)
        .await?;
    assert!(allows.iter().any(|entry| entry["kind"] == "allow"));

    // the execution completes (the connector double executes the effect)
    wait_status(&alice, &execution_id, "completed").await?;
    Ok(())
}
