//! The launcher's guard against the real iam: the decision matrix over
//! real tokens, real Cedar and the launcher's own attribute resolver —
//! the first consumer-side adoption of the ownership resolver (ADR-0012)
//! alongside the delegated-chain verification the sandbox landed
//! (`092edaa`).
//!
//! Postgres and NATS run as real containers (through bollard — the org's
//! precedent from the sandbox's full-stack test), the iam server boots in
//! process exactly the way its own API tests boot it, and the launcher
//! daemon serves its guarded router over the same bus. Then real tokens
//! decide:
//!
//! - the org-admin creates, reads, streams, stops, and lists harnesses;
//! - a plain authenticated principal can create and list harnesses, reads
//!   and stops **its own** run (the owner arm through the launcher's own
//!   resolver), and is denied on a run it does not own;
//! - a delegated agent token — really minted by iam — passes the
//!   owner-gated routes when, and only when, its chain verifies: the
//!   substituted principal is the delegator (the owner), and an agent
//!   token without a delegation is denied fail-closed;
//! - an expired delegation is denied fail-closed with the reason naming
//!   the expiry;
//! - an undeclared route grafts to `403`, a missing token to `401`, the
//!   public infrastructure routes answer without any token;
//! - every allow and every deny lands on the audit trail — asserted
//!   through iam's own `GET /v0/audit`.

mod common;

use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

/// One request through the guarded launcher API.
async fn request(
    stack: &Stack,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut builder = stack.client().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}{}", stack.launcher_base, path),
    );
    if let Some(token) = token {
        builder = builder.bearer_auth(token);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder
        .send()
        .await
        .expect("the request reaches the daemon");
    let status = response.status();
    let text = response.text().await.expect("the body reads");
    let body: Value = serde_json::from_str(&text).unwrap_or(json!({ "raw": text }));
    (status, body)
}

/// Polls until a run reaches the expected status, or panics naming the
/// last status.
async fn await_status(stack: &Stack, token: &str, run_id: Uuid, want: &str) -> TestResult<Value> {
    for _ in 0..300 {
        let (status, body) = request(
            stack,
            "GET",
            &format!("/v0/agents/{run_id}"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "the run reads: {body}");
        if body["status"].as_str() == Some(want) {
            return Ok(body);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the run never reached `{want}`");
}

/// Reads iam's audit trail until `predicate` holds on its entries, bounded —
/// the launcher's decisions reach the trail asynchronously (the guard
/// publishes on the bus, iam's subscriber persists: tens of milliseconds
/// idle, unbounded under load), so an instant read races the subscriber —
/// the CI flake this fixes — and a fixed sleep would only hide the race.
/// The predicate names the exact expected entries, so a real absence still
/// fails, after the bound, with the same diagnostic.
async fn await_audit(
    stack: &Stack,
    admin: &str,
    what: &str,
    predicate: impl Fn(&[Value]) -> bool,
) -> TestResult<Vec<Value>> {
    for _ in 0..50 {
        let response = stack
            .client()
            .get(format!("{}/v0/audit?limit=500", stack.iam_base))
            .bearer_auth(admin)
            .send()
            .await?;
        assert!(response.status().is_success());
        let audit: Value = response.json().await?;
        let entries = audit["entries"].as_array().cloned().unwrap_or_default();
        if predicate(&entries) {
            return Ok(entries);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    Err(format!("the audit trail never showed {what}").into())
}

/// The whole guarded launcher against the real iam.
#[tokio::test]
async fn the_real_guard_decides_over_real_tokens() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None, true).await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = scenario(&mut stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    // the success path owes zero containers: every container this run
    // created is gone from the engine
    assert_containers_gone(&docker, &names).await;
    Ok(())
}

/// The panic path owes the same zero containers as the success path: a
/// scenario that panics without an explicit teardown unwinds through
/// the stack's Drop guard, and the containers die with it.
#[tokio::test]
async fn a_panicked_scenario_still_leaves_zero_containers() -> TestResult<()> {
    // the stack boots and panics on a dedicated thread — the unwind
    // runs the Drop guard there, exactly the way a panicking test
    // thread does; the container names cross back before the panic so
    // the assertion below inspects exactly this run's containers
    let (tx, rx) = std::sync::mpsc::channel();
    let child = std::thread::spawn(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the panic-proof runtime");
        runtime.block_on(panic_without_teardown(tx))
    });
    let outcome = child.join();
    // a boot failure before the send drops the sender and would surface
    // here as a bare RecvError — the join outcome carries the real
    // diagnostic, so name it instead of losing it
    let names = match rx.recv() {
        Ok(names) => names,
        Err(_no_names) => match outcome {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Ok(())) => panic!("the proof thread ended without the names or the panic"),
            Ok(Err(error)) => panic!("the stack boot failed before the panic proof: {error}"),
        },
    };
    assert!(
        outcome.is_err(),
        "the deliberate panic unwound the proof thread"
    );
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    assert_containers_gone(&docker, &names).await;
    Ok(())
}

/// Boots a stack and panics mid-scenario without a teardown — the
/// unwind through `Stack`'s Drop guard is the only cleanup.
async fn panic_without_teardown(tx: std::sync::mpsc::Sender<Vec<String>>) -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None, true).await;
    let stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    for name in &names {
        docker
            .inspect_container(name, None)
            .await
            .map_err(|e| format!("the container {name} must be up before the panic: {e}"))?;
    }
    tx.send(names).expect("the names cross the panic");
    // the deliberate mid-scenario panic: no teardown call, so the
    // unwind through the stack's Drop guard is the only cleanup
    panic!("the deliberate mid-scenario panic");
}

/// The decision matrix.
async fn scenario(stack: &mut Stack) -> TestResult<()> {
    let admin = stack.admin.token.clone();
    let alice = stack
        .exchange_password("alice", "launcher-test-alice")
        .await?;

    // seed two runs with different owners: alice's and the admin's
    let alice_run = Uuid::now_v7();
    stack
        .store
        .create_run(
            alice_run,
            alice.principal_id,
            "ours",
            "ours",
            "alice's task",
            false,
            None,
            None,
            "local",
            Duration::from_secs(30),
        )
        .await?;
    let admin_run = Uuid::now_v7();
    stack
        .store
        .create_run(
            admin_run,
            stack.admin.principal_id,
            "ours",
            "ours",
            "admin's task",
            false,
            None,
            None,
            "local",
            Duration::from_secs(30),
        )
        .await?;

    // --- the ownership matrix (ADR-0012, consumer-side) ---------------
    // alice reads her own run: the owner arm through the launcher's own
    // resolver over its own store
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "alice reads her run: {body}"
    );

    // alice cannot read the admin's run: no role, not her resource
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{admin_run}"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "alice cannot read the admin's run: {body}"
    );

    // the admin reads alice's run: the org-admin role arm
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the admin reads alice's run: {body}"
    );

    // alice stops her own run: the owner arm
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{alice_run}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "alice stops her run: {body}"
    );
    assert_eq!(body["status"].as_str(), Some("stopped"));

    // the run is terminal now: the late stop of a monitor cannot reopen it
    // (the conditional transition), and alice can still read it
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"].as_str(), Some("stopped"));

    // alice cannot stop the admin's run
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{admin_run}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "alice cannot stop the admin's run: {body}"
    );

    // --- the delegated chain (the sandbox's landed pattern) -----------
    // a real delegation minted by iam for alice: the agent acts on behalf
    // of alice with a strictly smaller subset of her scopes
    let response = stack
        .client()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&alice.token)
        .json(&json!({ "agent_name": "guard-test-agent", "scopes": ["events.agent"], "ttl_seconds": 900 }))
        .send()
        .await?;
    assert!(response.status().is_success());
    let delegation: Value = response.json().await?;
    let agent_token = delegation["token"].as_str().expect("the agent token");

    // the delegated agent reads alice's run: the chain verifies, the
    // decision anchors on the delegator (alice, the owner) with roles
    // stripped and the delegation's scopes riding the principal
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(agent_token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the delegated agent passes the owner-gated route for its delegator: {body}"
    );

    // the delegated agent cannot read the admin's run: the substituted
    // principal is alice, not an admin — roles are never delegated
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{admin_run}"),
        Some(agent_token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the delegated agent inherits no roles: {body}"
    );

    // --- the admin-delegator case: roles stripped, pinned live --------
    // the escalation-sensitive case: an agent whose delegator IS an
    // org-admin. Alice's agent above proves the owner arm cannot match
    // for a foreign run — it proves nothing about roles (alice has
    // none). If roles leaked onto the substituted principal, the
    // admin's agent would clear the role arm on ANY run; this case
    // pins that they never do. The delegator is a fresh org-admin that
    // holds the delegated scope, the way the sandbox suite builds its
    // delegators
    let response = stack
        .client()
        .post(format!("{}/v0/principals", stack.iam_base))
        .bearer_auth(&admin)
        .json(&json!({
            "kind": "human",
            "name": "guard-admin-delegator",
            "password": "guard-test-admin-delegator",
            "roles": ["org-admin"],
            "scopes": ["events.agent", "events.run"],
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the admin creates the org-admin delegator: {}",
        response.text().await?
    );
    let delegator = stack
        .exchange_password("guard-admin-delegator", "guard-test-admin-delegator")
        .await?;
    let response = stack
        .client()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&delegator.token)
        .json(&json!({
            "agent_name": "guard-test-admin-agent",
            "scopes": ["events.agent"],
            "ttl_seconds": 900
        }))
        .send()
        .await?;
    assert!(
        response.status().is_success(),
        "iam mints the org-admin's delegation"
    );
    let admin_delegation: Value = response.json().await?;
    let admin_agent_token = admin_delegation["token"]
        .as_str()
        .expect("the admin's agent token");
    let admin_agent_id: Uuid = admin_delegation["agent_id"]
        .as_str()
        .expect("the admin's agent id")
        .parse()?;
    let admin_delegation_id: Uuid = admin_delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    // the delegator's own run: where the owner arm can match
    let delegator_run = Uuid::now_v7();
    stack
        .store
        .create_run(
            delegator_run,
            delegator.principal_id,
            "ours",
            "ours",
            "the delegator's task",
            false,
            None,
            None,
            "local",
            Duration::from_secs(30),
        )
        .await?;

    // alice's run is not the admin's: the owner arm cannot match, and
    // the 403 proves the role arm is dead for the substituted principal
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(admin_agent_token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the org-admin's delegated agent reads no role into alice's run: {body}"
    );

    // a role-only surface — iam's own audit query, org-admin-only, no
    // owner arm: the substitution denies there too, the admin's agent
    // is an org-admin nowhere
    let response = stack
        .client()
        .get(format!("{}/v0/audit", stack.iam_base))
        .bearer_auth(admin_agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::FORBIDDEN,
        "the admin's delegated agent is denied on the role-only surface"
    );

    // the delegator's own run is where the owner arm matches: the
    // agent passes for its delegator, and the allow row on iam's trail
    // carries the attribution — the agent decided, the delegator is
    // accountable
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{delegator_run}"),
        Some(admin_agent_token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin's delegated agent reads the delegator's own run (the owner arm): {body}"
    );
    let agent_id = admin_agent_id.to_string();
    let attributed_resource = format!("LauncherRun::{delegator_run}");
    let events = await_audit(
        stack,
        &admin,
        "the substituted allow attributed to the agent",
        |entries| {
            entries.iter().any(|event| {
                event["action"].as_str() == Some("launcher.agents.read")
                    && event["principal_id"].as_str() == Some(agent_id.as_str())
                    && event["resource"].as_str() == Some(attributed_resource.as_str())
            })
        },
    )
    .await?;
    let attributed = events
        .iter()
        .find(|event| {
            event["action"].as_str() == Some("launcher.agents.read")
                && event["principal_id"].as_str() == Some(agent_id.as_str())
                && event["resource"].as_str() == Some(attributed_resource.as_str())
        })
        .expect("the substituted allow is attributed to the agent on iam's trail");
    let delegator_id = delegator.principal_id.to_string();
    assert_eq!(
        attributed["context"]["actor_id"].as_str(),
        Some(delegator_id.as_str()),
        "the allow row names the delegator as the accountable actor"
    );
    let delegation_id = admin_delegation_id.to_string();
    assert_eq!(
        attributed["context"]["delegation_id"].as_str(),
        Some(delegation_id.as_str()),
        "the allow row names the delegation"
    );

    // and one line on the resolver: an unknown run denies fail-closed
    let (status, _body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{}", Uuid::now_v7()),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "an unknown run denies (the resolver's unknown posture)"
    );

    // --- the broken chains (fail-closed) ------------------------------
    // (a) an agent token with no on-behalf-of chain: the test holds the
    // signing authority (it booted iam), so it can mint the one shape iam
    // would never issue — the guard denies before anything loads
    let chainless = stack.authority.issue(aioverload_iam::TokenRequest {
        subject: Uuid::now_v7(),
        kind: aioverload_iam::principal::PrincipalKind::Agent,
        scopes: &["events.agent".to_string()],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: std::time::Duration::from_secs(600),
    })?;
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(&chainless.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the chainless agent token denies fail-closed: {body}"
    );
    let reason = body["error"].as_str().unwrap_or_default();
    assert!(
        reason.contains("acts through a delegation"),
        "the deny names the break: {reason}"
    );

    // (b) a delegation whose RECORD expired while its token still verifies:
    // the record is the source of truth — the consumer guard reads the
    // fresh record through iam's introspection and denies on it. The test
    // ages the record behind iam's back, exactly what a clock or a manual
    // expiry would do.
    let response = stack
        .client()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&alice.token)
        .json(&json!({ "agent_name": "guard-test-aged", "scopes": ["events.agent"], "ttl_seconds": 900 }))
        .send()
        .await?;
    assert!(response.status().is_success());
    let aged: Value = response.json().await?;
    let aged_token = aged["token"]
        .as_str()
        .expect("the aged agent token")
        .to_string();
    let delegation_id: Uuid = aged["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    sqlx::query("UPDATE delegations SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(delegation_id)
        .execute(&stack.iam_pool)
        .await?;
    let (status, body) = request(
        stack,
        "GET",
        &format!("/v0/agents/{alice_run}"),
        Some(&aged_token),
        None,
    )
    .await;
    // iam's own guard verifies the agent's chain on the self-read the
    // launcher's source performs, so the broken chain denies at iam
    // first — the launcher's guard fails closed at its source (the
    // 503 source-error class, ADR-0012): deny either way, audited
    assert!(
        status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "the aged delegation denies fail-closed, at iam's chain check or the launcher's source: {body}"
    );
    assert_ne!(
        status,
        reqwest::StatusCode::OK,
        "no broken chain ever passes"
    );

    // --- the catalog and the create route -----------------------------
    // any authenticated principal lists the harnesses (empty conditions)
    let (status, body) = request(stack, "GET", "/v0/harnesses", Some(&alice.token), None).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let listed = body.as_array().expect("the catalog list");
    assert!(
        listed
            .iter()
            .any(|h| h["id"] == "claude-code" && h["acp"] == json!(false)),
        "the committed catalog lists claude-code: {body}"
    );
    assert!(
        listed
            .iter()
            .any(|h| h["id"] == "kimi" && h["acp"] == json!(true)),
        "the committed catalog lists kimi as ACP: {body}"
    );

    // create with an unknown harness: the guard ALLOWS (empty conditions),
    // the handler refuses — the route itself is not the policy
    let (status, body) = request(
        stack,
        "POST",
        "/v0/agents",
        Some(&alice.token),
        Some(json!({ "harness": "no-such-harness", "prompt": "x" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the unknown harness fails in the handler, not the guard: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("no harness"),
        "the error names the phase: {body}"
    );

    // --- the infrastructure and denial shapes --------------------------
    // undeclared route: denied before any handler logic
    let (status, _body) = request(stack, "GET", "/v0/undeclared", Some(&alice.token), None).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // no token: 401
    let (status, _body) = request(stack, "GET", "/v0/harnesses", None, None).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // a garbage token: 401
    let (status, _body) = request(
        stack,
        "GET",
        "/v0/harnesses",
        Some("v4.public.garbage"),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // infrastructure probes and OpenAPI documents are owned by aioverload-app,
    // never declared on the launcher module router — the guard denies them
    let (status, _body) = request(stack, "GET", "/healthz", None, None).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    let (status, _body) = request(stack, "GET", "/openapi.json", None, None).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // --- the audit trail: iam's own query surface ---------------------
    // The launcher's decisions reach the trail asynchronously: poll,
    // bounded, until the scenario's fail-closed deny has landed — the
    // instant read this replaces raced iam's audit subscriber (the CI
    // flake: the newest launcher events were still in flight at read
    // time).
    let events = await_audit(
        stack,
        &admin,
        "the launcher's fail-closed deny on the broken chain",
        |entries| {
            entries.iter().any(|event| {
                event["source"].as_str() == Some("launcher-service")
                    && event["kind"].as_str() == Some("deny")
                    && event["reason"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("fails closed")
            })
        },
    )
    .await?;
    let launcher_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["source"].as_str() == Some("launcher-service"))
        .collect();
    assert!(
        !launcher_events.is_empty(),
        "the launcher's decisions land on the audit trail: {events:?}"
    );
    assert!(
        launcher_events.iter().any(|event| event["action"].as_str()
            == Some("launcher.agents.read")
            && event["kind"].as_str() == Some("allow")),
        "an allow is audited: {:?}",
        launcher_events
            .iter()
            .map(|e| e["action"].clone())
            .collect::<Vec<_>>()
    );
    assert!(
        launcher_events.iter().any(|event| event["action"].as_str()
            == Some("launcher.agents.read")
            && event["kind"].as_str() == Some("deny")),
        "a deny is audited"
    );
    // the aged chain breaks in layers, both audited: iam's own guard
    // denies the agent's self-read naming the expired delegation (its
    // trail), and the launcher's guard fails closed at its source — the
    // launcher's deny is the fail-closed principal-read reason
    assert!(
        launcher_events
            .iter()
            .any(|event| event["kind"].as_str() == Some("deny")
                && event["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("fails closed")),
        "the launcher's fail-closed deny on the broken chain is audited: {:?}",
        launcher_events
            .iter()
            .map(|e| e["reason"].clone())
            .collect::<Vec<_>>()
    );
    assert!(
        events.iter().any(|event| event["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("expired")),
        "iam's own trail names the expired delegation that broke the chain"
    );

    let _ = await_status; // used by the adapters test file's pattern
    Ok(())
}
