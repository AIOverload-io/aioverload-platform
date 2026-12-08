//! The generic capability suites (ADR-0022 §6, §8; ADR-0023 §4): the
//! segmented action routing (every connector's command rides its exact
//! subject subtree) and the agent-step text capture through the launcher's
//! guarded output route — proven against the real service binary, real
//! Postgres+DBOS, real NATS and real IAM, with the terminal work behind the
//! production-real guard and journals. No vendor adapter is involved: the
//! connectors here are generic test names, and the launcher's HTTP read
//! face is a stub serving canned run records.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// A definition from JSON.
fn def(value: Value) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(value).expect("the definition parses")
}

/// The boot + service + admin wiring, with the service pointed at the given
/// launcher read URL.
struct Wired {
    stack: Stack,
    _service: ServiceProc,
    admin: Api,
}

async fn wire(launcher_url: &str) -> TestResult<Wired> {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn_with_launcher(&stack, &service_token, launcher_url).await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    Ok(Wired {
        stack,
        _service: service,
        admin,
    })
}

/// Segmented action routing: two action steps on two different connectors —
/// each command rides its connector's exact subject subtree, the double's
/// per-connector contracts resolve them, and the correlated outcomes route
/// back to the right steps.
#[tokio::test(flavor = "multi_thread")]
async fn segmented_action_routing() -> TestResult {
    let wired = wire("http://127.0.0.1:1").await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "routing", "version": 1,
            "steps": [
                { "id": "first", "kind": "action", "timeout_secs": 60,
                  "action": { "connector": "ledger", "operation": "charge", "params": { "amount": 42 } } },
                { "id": "second", "kind": "action", "timeout_secs": 60,
                  "action": { "connector": "pagerduty", "operation": "page", "params": { "severity": "high" } } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "routing",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");

    // each command arrived on its connector's exact subject
    let first_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "first");
    let second_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "second");
    assert_eq!(
        wired
            .stack
            .connector
            .effect_subject(first_seid)
            .await?
            .as_deref(),
        Some(format!("workflows.v0.action.ledger.{first_seid}.cmd.invoke").as_str())
    );
    assert_eq!(
        wired
            .stack
            .connector
            .effect_subject(second_seid)
            .await?
            .as_deref(),
        Some(format!("workflows.v0.action.pagerduty.{second_seid}.cmd.invoke").as_str())
    );
    // and each step recorded its own effect's payload
    let first = wired
        .stack
        .connector
        .effect_payload(first_seid)
        .await?
        .expect("the first effect ran");
    assert_eq!(first["action"]["connector"], "ledger");
    let second = wired
        .stack
        .connector
        .effect_payload(second_seid)
        .await?
        .expect("the second effect ran");
    assert_eq!(second["action"]["connector"], "pagerduty");
    Ok(())
}

/// A definition whose agent step's captured text feeds the action step's
/// params through a `${…}` template.
fn triage_like(name: &str) -> Value {
    json!({
        "name": name, "version": 1,
        "steps": [
            { "id": "triage", "kind": "agent", "timeout_secs": 60,
              "agent": { "harness": "ours", "prompt": "triage ${input.issue}" } },
            { "id": "notify", "kind": "action", "timeout_secs": 60,
              "action": { "connector": "ledger", "operation": "post",
                          "params": { "body": "${steps.triage.output.text}", "issue": "${input.issue}" } } }
        ]
    })
}

/// Agent text capture: the terminal run's last assistant text lands in the
/// agent step's record and flows through the template into the action
/// command's params.
#[tokio::test(flavor = "multi_thread")]
async fn agent_text_capture_flows_into_params() -> TestResult {
    let stub = LauncherReadStub::spawn(Some("the flaky test is a timing race".to_string())).await?;
    let wired = wire(&stub.base).await?;
    publish_definition(&wired.admin, &def(triage_like("capture"))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "capture",
        1,
        Some(&execution_id),
        json!({ "issue": "PROJ-7" }),
        None,
    )
    .await?;
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");

    // the agent step's record carries the captured text
    let triage = &view["outcome"]["context"]["steps"]["triage"];
    assert_eq!(triage["status"], "success");
    assert_eq!(triage["output"]["text"], "the flaky test is a timing race");

    // and the action command's params carry the templated values
    let notify_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "notify");
    let payload = wired
        .stack
        .connector
        .effect_payload(notify_seid)
        .await?
        .expect("the notify effect ran");
    assert_eq!(
        payload["action"]["params"]["body"],
        "the flaky test is a timing race"
    );
    assert_eq!(payload["action"]["params"]["issue"], "PROJ-7");
    // the agent step's prompt was templated too — the launcher double
    // recorded the run payload
    let run_id = aioverload_workflows::ids::step_execution_id(&execution_id, "triage");
    let run = wired
        .stack
        .launcher
        .run_payload(run_id)
        .await?
        .expect("the run was created");
    assert_eq!(run["prompt"], "triage PROJ-7");
    Ok(())
}

/// Terminal-without-text stays honest: the agent step's record omits `text`,
/// and the `${steps.triage.output.text}` template fails the action step
/// deterministically before any effect — nothing is published.
#[tokio::test(flavor = "multi_thread")]
async fn terminal_without_text_fails_the_template_pre_effect() -> TestResult {
    let stub = LauncherReadStub::spawn(None).await?;
    let wired = wire(&stub.base).await?;
    publish_definition(&wired.admin, &def(triage_like("no-text"))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "no-text",
        1,
        Some(&execution_id),
        json!({ "issue": "PROJ-9" }),
        None,
    )
    .await?;
    let view = wait_status(&wired.admin, &execution_id, "failed").await?;
    assert_eq!(view["outcome"]["status"], "failed");

    // the agent step succeeded but recorded no text
    let triage = &view["outcome"]["context"]["steps"]["triage"];
    assert_eq!(triage["status"], "success");
    assert!(
        triage["output"].get("text").is_none(),
        "a text-less run omits text: {triage}"
    );
    // the action step failed deterministically on the missing path
    let notify = &view["outcome"]["context"]["steps"]["notify"];
    assert_eq!(notify["status"], "failed");
    let error = notify["output"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("steps.triage.output.text"), "{error}");
    // and nothing was published for it
    let notify_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "notify");
    assert!(
        wired
            .stack
            .connector
            .effect_payload(notify_seid)
            .await?
            .is_none(),
        "the missing-path failure happened before any effect"
    );
    Ok(())
}
