//! The execution initiator (the members arm): the human an execution is
//! initiated for reads the execution detail and steps beside the owner —
//! and nothing more. The resolver exposes the stored initiator as the
//! resource's `members` (an empty set for a pre-column NULL row, so legacy
//! executions deny exactly as before); only the read action
//! (`workflows.executions.get`, detail AND steps, HTTP and NATS alike)
//! carries the arm — cancel and signal stay owner-only. Anti-spoof: the
//! HTTP face forces the caller's own id (an explicitly different value is
//! a 400 before any effect); the NATS face accepts a non-null initiator
//! only from a machine publisher or as the publisher's own id; a replay
//! naming a different initiator conflicts.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// A definition from JSON.
fn def(value: Value) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(value).expect("the definition parses")
}

/// A one-step wait definition: the execution stays `running` — readable,
/// cancellable — until the admin cancels it.
fn hold(name: &str) -> Value {
    json!({
        "name": name, "version": 1,
        "steps": [
            { "id": "wait", "kind": "wait", "timeout_secs": 300,
              "wait": { "type": "event", "topic": "never" } }
        ]
    })
}

/// The boot + service + admin wiring every case shares.
struct Wired {
    stack: Stack,
    service: ServiceProc,
    admin: Api,
}

async fn wire() -> TestResult<Wired> {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    Ok(Wired {
        stack,
        service,
        admin,
    })
}

/// How many projection rows carry this execution id.
async fn execution_rows(stack: &Stack, execution_id: &str) -> TestResult<i64> {
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&stack.pool)
            .await?;
    Ok(count)
}

/// The stored initiator of one execution row.
async fn stored_initiator(stack: &Stack, execution_id: &str) -> TestResult<Option<Uuid>> {
    let (initiator,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&stack.pool)
            .await?;
    Ok(initiator)
}

/// The resolver, on both ports: the stored initiator is the members arm; a
/// NULL initiator resolves an EMPTY set — never an omitted attribute.
#[tokio::test(flavor = "multi_thread")]
async fn the_resolver_exposes_the_initiator_as_members() -> TestResult {
    let stack = boot().await?;
    aioverload_workflows::store::migrate(&stack.pool).await?;
    let store = aioverload_workflows::store::Store::new(
        stack.pool.clone(),
        std::time::Duration::from_secs(30),
    );
    let alice = Uuid::now_v7();
    let machine = Uuid::now_v7();
    let with_initiator = Uuid::now_v7().to_string();
    let legacy = Uuid::now_v7().to_string();
    for (execution_id, initiator_id) in [
        (with_initiator.clone(), Some(alice)),
        (legacy.clone(), None),
    ] {
        let claimed = store
            .insert_execution(&aioverload_workflows::store::ExecutionInsert {
                execution_id: execution_id.clone(),
                definition_name: "hold".to_string(),
                definition_version: 1,
                owner_id: machine,
                job_id: None,
                correlation_id: Uuid::now_v7(),
                causation_id: Uuid::now_v7(),
                input_hash: "hash".to_string(),
                initiator_id,
            })
            .await?;
        assert!(claimed, "the row is claimed");
    }

    let owners = aioverload_workflows::commands::WorkflowOwners::new(store);
    // the events OwnerResolver port (the NATS guard)
    let attributes = aioverload_events::command::OwnerResolver::resolve(
        &owners,
        "WorkflowExecution",
        &with_initiator,
    )
    .await?
    .expect("the execution resolves");
    assert_eq!(attributes.owner, vec![machine]);
    assert_eq!(
        attributes.members,
        vec![alice],
        "the events port exposes the initiator as members"
    );
    let attributes =
        aioverload_events::command::OwnerResolver::resolve(&owners, "WorkflowExecution", &legacy)
            .await?
            .expect("the legacy execution resolves");
    assert_eq!(
        attributes.members,
        Vec::<Uuid>::new(),
        "a NULL initiator resolves an EMPTY member set on the events port"
    );
    // the iam AttributeResolver port (the HTTP guard)
    let attributes = aioverload_iam::resource::AttributeResolver::resolve(
        &owners,
        "WorkflowExecution",
        &with_initiator,
    )
    .await?
    .expect("the execution resolves");
    assert_eq!(attributes.owner, vec![machine]);
    assert_eq!(
        attributes.members,
        vec![alice],
        "the iam port exposes the initiator as members"
    );
    let attributes =
        aioverload_iam::resource::AttributeResolver::resolve(&owners, "WorkflowExecution", &legacy)
            .await?
            .expect("the legacy execution resolves");
    assert_eq!(
        attributes.members,
        Vec::<Uuid>::new(),
        "a NULL initiator resolves an EMPTY member set on the iam port"
    );
    Ok(())
}

/// The HTTP anti-spoof: an explicitly different initiator is a 400 before
/// any effect; the caller's id is forced; a replay naming a different
/// initiator conflicts.
#[tokio::test(flavor = "multi_thread")]
async fn the_http_face_forces_the_caller_and_refuses_spoofs() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let (bob_token, bob_id) = wired.stack.create_human("bob", "bob-password").await?;
    let alice = Api::new(&wired.service.base, &alice_token);
    let _ = bob_token;
    publish_definition(&wired.admin, &def(hold("http-spoof"))).await?;

    // an explicitly different initiator: a deterministic 400, no row
    let spoofed = Uuid::now_v7().to_string();
    let (status, body) = alice
        .post_err(
            "/v0/executions",
            &json!({ "name": "http-spoof", "version": 1, "execution_id": spoofed, "input": {}, "initiator_id": bob_id }),
        )
        .await?;
    assert_eq!(status, 400, "the spoofed initiator is a 400: {body}");
    assert_eq!(
        execution_rows(&wired.stack, &spoofed).await?,
        0,
        "the refused start persisted nothing"
    );

    // the caller's own id is accepted — and forced when absent
    let own = Uuid::now_v7().to_string();
    let (status, _) = alice
        .post(
            "/v0/executions",
            &json!({ "name": "http-spoof", "version": 1, "execution_id": own, "input": {}, "initiator_id": alice_id }),
        )
        .await?;
    assert_eq!(status, 201);
    assert_eq!(stored_initiator(&wired.stack, &own).await?, Some(alice_id));
    let forced = Uuid::now_v7().to_string();
    let (status, _) = alice
        .post(
            "/v0/executions",
            &json!({ "name": "http-spoof", "version": 1, "execution_id": forced, "input": {} }),
        )
        .await?;
    assert_eq!(status, 201);
    assert_eq!(
        stored_initiator(&wired.stack, &forced).await?,
        Some(alice_id),
        "the HTTP face forces the caller as the initiator"
    );

    // a replay naming a different initiator conflicts — never a silent
    // keep-first: the admin's start of the same id forces THEIR id, which
    // is not the recorded initiator
    let (status, body) = wired
        .admin
        .post_err(
            "/v0/executions",
            &json!({ "name": "http-spoof", "version": 1, "execution_id": own, "input": {} }),
        )
        .await?;
    assert_eq!(
        status, 409,
        "the replay with a different initiator conflicts: {body}"
    );
    assert_eq!(
        stored_initiator(&wired.stack, &own).await?,
        Some(alice_id),
        "the conflict changed nothing"
    );
    // the same-initiator replay is the idempotent 200 it always was
    let (status, body) = alice
        .post(
            "/v0/executions",
            &json!({ "name": "http-spoof", "version": 1, "execution_id": own, "input": {} }),
        )
        .await?;
    assert_eq!(status, 200, "the same-content replay replays: {body}");
    assert_eq!(body["replayed"], true);
    Ok(())
}

/// The NATS anti-spoof: a machine names any initiator, a human only their
/// own, and a replay naming a different initiator conflicts.
#[tokio::test(flavor = "multi_thread")]
async fn the_nats_face_accepts_machine_or_self_and_conflicts_on_replay() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let (_, bob_id) = wired.stack.create_human("bob", "bob-password").await?;
    let (machine_token, machine_id) = wired
        .stack
        .create_machine("factory-service", &["events.sandbox"])
        .await?;
    publish_definition(&wired.admin, &def(hold("nats-spoof"))).await?;

    // a human naming ANOTHER initiator is refused before any effect
    let spoofed = Uuid::now_v7().to_string();
    let outcome = nats_command(
        &wired.stack,
        &alice_token,
        "execution",
        &spoofed,
        "start",
        json!({ "name": "nats-spoof", "version": 1, "execution_id": spoofed, "input": {}, "initiator_id": bob_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .is_some_and(|error| error.contains("initiator_id")),
        "the spoofed initiator is refused: {outcome}"
    );
    assert_eq!(
        execution_rows(&wired.stack, &spoofed).await?,
        0,
        "the refused start persisted nothing"
    );

    // a machine names any initiator: the execution belongs to the machine,
    // the human is the initiator
    let run = Uuid::now_v7().to_string();
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        "execution",
        &run,
        "start",
        json!({ "name": "nats-spoof", "version": 1, "execution_id": run, "input": {}, "initiator_id": alice_id }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the machine's start is accepted: {outcome}"
    );
    let row: (Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT owner_id, initiator_id FROM executions WHERE execution_id = $1")
            .bind(&run)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(row.0, machine_id, "the machine owns the execution");
    assert_eq!(row.1, Some(alice_id), "the human is the initiator");

    // a human naming their OWN id is accepted (the self arm)
    let own = Uuid::now_v7().to_string();
    let outcome = nats_command(
        &wired.stack,
        &alice_token,
        "execution",
        &own,
        "start",
        json!({ "name": "nats-spoof", "version": 1, "execution_id": own, "input": {}, "initiator_id": alice_id }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the publisher's own id is accepted: {outcome}"
    );

    // a replay (a fresh envelope) naming a DIFFERENT initiator conflicts
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        "execution",
        &run,
        "start",
        json!({ "name": "nats-spoof", "version": 1, "execution_id": run, "input": {}, "initiator_id": bob_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .is_some_and(|error| error.contains("different content")),
        "the divergent replay conflicts: {outcome}"
    );
    assert_eq!(
        stored_initiator(&wired.stack, &run).await?,
        Some(alice_id),
        "the conflict changed nothing"
    );
    // the same-initiator replay is the idempotent Ok it always was
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        "execution",
        &run,
        "start",
        json!({ "name": "nats-spoof", "version": 1, "execution_id": run, "input": {}, "initiator_id": alice_id }),
    )
    .await?;
    assert_eq!(
        outcome["Ok"]["replayed"], true,
        "the same-content replay replays: {outcome}"
    );
    Ok(())
}

/// The read matrix: the initiator reads detail and steps on both faces;
/// another human denies; cancel and signal stay owner-only; the legacy
/// NULL row denies exactly as before.
#[tokio::test(flavor = "multi_thread")]
async fn the_read_matrix_admits_the_initiator_only() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let (bob_token, bob_id) = wired.stack.create_human("bob", "bob-password").await?;
    let (machine_token, _) = wired
        .stack
        .create_machine("factory-service", &["events.sandbox"])
        .await?;
    let alice = Api::new(&wired.service.base, &alice_token);
    let bob = Api::new(&wired.service.base, &bob_token);
    publish_definition(&wired.admin, &def(hold("matrix"))).await?;

    // the machine starts two executions: one initiated for alice, one
    // legacy (no initiator)
    let initiated = Uuid::now_v7().to_string();
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        "execution",
        &initiated,
        "start",
        json!({ "name": "matrix", "version": 1, "execution_id": initiated, "input": {}, "initiator_id": alice_id }),
    )
    .await?;
    assert!(outcome["Ok"].is_object(), "the initiated start: {outcome}");
    let legacy = Uuid::now_v7().to_string();
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        "execution",
        &legacy,
        "start",
        json!({ "name": "matrix", "version": 1, "execution_id": legacy, "input": {} }),
    )
    .await?;
    assert!(outcome["Ok"].is_object(), "the legacy start: {outcome}");

    // the initiator reads detail and steps over HTTP
    let (status, view) = alice.get(&format!("/v0/executions/{initiated}")).await?;
    assert_eq!(status, 200, "the initiator reads the detail: {view}");
    assert_eq!(view["status"], "running");
    let (status, detail) = alice
        .get(&format!("/v0/executions/{initiated}/steps"))
        .await?;
    assert_eq!(status, 200, "the initiator reads the steps: {detail}");

    // ...and over the NATS face (the same action, the same members arm)
    let outcome = nats_command(
        &wired.stack,
        &alice_token,
        "execution",
        &initiated,
        "get",
        json!({}),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the initiator reads over the command face: {outcome}"
    );

    // another human denies on both reads
    let (status, _) = bob.get(&format!("/v0/executions/{initiated}")).await?;
    assert_eq!(status, 403, "another human is denied the detail");
    let (status, _) = bob
        .get(&format!("/v0/executions/{initiated}/steps"))
        .await?;
    assert_eq!(status, 403, "another human is denied the steps");
    // the NATS deny is reply-less by design — the bounded wait times out —
    // and the denial is audited on iam's trail
    let denied = nats_command(
        &wired.stack,
        &bob_token,
        "execution",
        &initiated,
        "get",
        json!({}),
    )
    .await;
    assert!(
        denied.is_err(),
        "the foreign NATS read never answers: {denied:?}"
    );
    let entries = wired
        .stack
        .audit_entries("workflows.executions.get", bob_id)
        .await?;
    assert!(
        entries.iter().any(|entry| entry["kind"] == "deny"),
        "the foreign read's denial is audited: {entries:?}"
    );

    // the initiator does NOT acquire cancel or signal — the members arm
    // widens the read action only
    let (status, _) = alice
        .post_err(&format!("/v0/executions/{initiated}/cancel"), &json!({}))
        .await?;
    assert_eq!(status, 403, "the initiator cannot cancel");
    let (status, _) = alice
        .post_err(
            &format!("/v0/executions/{initiated}/signals"),
            &json!({ "topic": "never", "payload": {} }),
        )
        .await?;
    assert_eq!(status, 403, "the initiator cannot signal");

    // the org-admin role arm is unchanged on every route
    let (status, _) = wired
        .admin
        .get(&format!("/v0/executions/{initiated}"))
        .await?;
    assert_eq!(status, 200, "the org-admin reads");

    // the legacy NULL row denies the non-owner exactly as before
    let (status, _) = alice.get(&format!("/v0/executions/{legacy}")).await?;
    assert_eq!(status, 403, "a legacy NULL-initiator execution denies");
    let (status, _) = wired.admin.get(&format!("/v0/executions/{legacy}")).await?;
    assert_eq!(status, 200, "the org-admin reads the legacy execution");

    // the owner (the machine) cancels both — the owner arm is unchanged
    for execution in [&initiated, &legacy] {
        let outcome = nats_command(
            &wired.stack,
            &machine_token,
            "execution",
            execution,
            "cancel",
            json!({}),
        )
        .await?;
        assert!(outcome["Ok"].is_object(), "the owner cancels: {outcome}");
    }
    Ok(())
}
