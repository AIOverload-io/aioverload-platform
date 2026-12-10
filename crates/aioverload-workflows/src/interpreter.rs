//! The generic interpreter: ONE registered DBOS workflow (`interpret`) that
//! executes any pinned [`WorkflowDefinition`] (ADR-0018 decision 7). There
//! are no per-definition workflows and no engine types in the public
//! contracts — the definition is data, pinned verbatim into the workflow
//! input, so a recovery replays the same definition the first run saw.
//!
//! Determinism rules honored here (DBOS replays the body on recovery):
//!
//! - every non-deterministic or effectful operation lives in a `dbos::step`,
//!   a durable primitive (`sleep`, `recv`), or a child workflow;
//! - step names derive from definition step ids only;
//! - all ids are UUIDv5 derivations of the execution id and step ids
//!   (see [`crate::ids`]) — no clock, no RNG in the body;
//! - the step context is a `BTreeMap`, so the execution view is ordered and
//!   replays identically.

// Every function here returns the engine's own `dbos::Error` (≥192 bytes);
// boxing it would distort the engine-facing signatures for no benefit.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use dbos::{DBOS, Error, StartOptions, StepOptions, WorkflowRef};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::SharedResult;
use crate::agent;
use crate::contracts::{
    ApprovalSignal, ExecutionCompleted, ExecutionOutcome, OutcomeStatus, StepRecordOut, StepStatus,
};
use crate::definition::{StepDefinition, StepKind, WaitSpec, WorkflowDefinition, eval_condition};
use crate::effects;
use crate::ids;

/// The registered name of the one interpreter workflow.
pub const INTERPRETER_NAME: &str = "interpret";

/// Everything the interpreter needs beyond the pinned input: the bus it
/// publishes commands on and the proof minter that proves them (the
/// service's own IAM credential) — the effect clients' deps.
pub type InterpreterDeps = crate::effects::EffectDeps;

/// The typed reference to the registered interpreter.
pub type InterpreterRef = WorkflowRef<InterpretInput, ExecutionOutcome, StepFailure>;

/// The retryable failure of one step attempt (the engine retries it per the
/// step's [`StepOptions`]); a deterministic effect failure is a *value*
/// ([`StepStatus::Failed`]), never this error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepFailure(pub String);

impl std::fmt::Display for StepFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for StepFailure {}

/// The pinned workflow input: the definition travels verbatim, so a
/// recovery can never observe a different definition than the first run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterpretInput {
    /// The execution id — also the DBOS workflow id.
    pub execution_id: String,
    /// The WorkflowExecution's id (ADR-0017): the root execution's UUID,
    /// inherited unchanged by every child sub-execution, so an agent step's
    /// run references the WorkflowExecution it belongs to.
    pub workflow_execution_id: Uuid,
    /// The pinned definition.
    pub definition: WorkflowDefinition,
    /// Every subworkflow reference, resolved and pinned at start
    /// (`name@version` → definition).
    #[serde(default)]
    pub resolved: BTreeMap<String, WorkflowDefinition>,
    /// The causal root (the WorkItem).
    pub correlation_id: Uuid,
    /// What caused this execution (the root cause for a root execution, the
    /// parent step-execution id for a child).
    pub causation_id: Uuid,
    /// The Job this execution belongs to (ADR-0017), when given.
    #[serde(default)]
    pub job_id: Option<Uuid>,
    /// The human the execution is initiated for, pinned at start from the
    /// face-validated request and inherited by every child sub-execution —
    /// the agent step reads it here, never from the step's own input.
    #[serde(default)]
    pub initiator_id: Option<Uuid>,
    /// The initial input data.
    #[serde(default)]
    pub input: Value,
}

/// Registers the interpreter under [`INTERPRETER_NAME`]. The closure
/// captures a self-reference (set right after registration, before launch)
/// so parallel and subworkflow steps can start child executions of the same
/// interpreter.
///
/// # Errors
///
/// Returns the engine's registration error.
// The Err variant is the engine's own `dbos::Error` (≥192 bytes); boxing it
// would distort the re-exported engine signature for no benefit.
#[allow(clippy::result_large_err)]
pub fn register(dbos: &DBOS, deps: Arc<InterpreterDeps>) -> dbos::Result<InterpreterRef> {
    let self_slot: Arc<OnceLock<InterpreterRef>> = Arc::new(OnceLock::new());
    let captured = self_slot.clone();
    let reference = dbos.register_workflow(INTERPRETER_NAME, move |input: InterpretInput| {
        let deps = deps.clone();
        let self_slot = captured.clone();
        async move { interpret(input, deps, self_slot).await }
    })?;
    let _ = self_slot.set(reference.clone());
    Ok(reference)
}

/// The execution view conditions branch on and effect commands carry.
fn view(input: &InterpretInput, ctx: &BTreeMap<String, StepRecordOut>) -> Value {
    json!({ "input": input.input, "steps": ctx })
}

// ---------------------------------------------------------------------------
// Minimal generic templating (ADR-0022 §8): `${dotted.path}` references in
// `AgentSpec.prompt` and `ActionSpec.params`, resolved against the execution
// view with the condition-path grammar. A whole-string reference substitutes
// the typed JSON value; a reference embedded in prose stringifies; `$${`
// escapes to a literal `${`; a missing path fails the step deterministically
// before any publish or run. No expression language — no filters, functions
// or conditionals.
// ---------------------------------------------------------------------------

/// One parsed piece of a template string.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplatePart {
    /// Literal text (escapes already resolved).
    Lit(String),
    /// A `${dotted.path}` reference.
    Ref(String),
}

/// Walks a dotted path against the view; `None` when any segment is absent
/// (a present `null` is a value, not a missing path).
fn template_path<'a>(view: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = view;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

/// Parses a template string into literal and reference parts.
fn parse_template(template: &str) -> Result<Vec<TemplatePart>, String> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut rest = template;
    while let Some(at) = rest.find('$') {
        literal.push_str(&rest[..at]);
        let after = &rest[at..];
        if let Some(escaped) = after.strip_prefix("$${") {
            literal.push_str("${");
            rest = escaped;
        } else if let Some(reference) = after.strip_prefix("${") {
            let end = reference
                .find('}')
                .ok_or_else(|| format!("the template `{template}` has an unterminated `${{`"))?;
            let path = &reference[..end];
            if path.is_empty() || path.split('.').any(str::is_empty) {
                return Err(format!(
                    "the template `{template}` has a malformed path `${{{path}}}`"
                ));
            }
            if !literal.is_empty() {
                parts.push(TemplatePart::Lit(std::mem::take(&mut literal)));
            }
            parts.push(TemplatePart::Ref(path.to_string()));
            rest = &reference[end + 1..];
        } else {
            literal.push('$');
            rest = &after[1..];
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        parts.push(TemplatePart::Lit(literal));
    }
    Ok(parts)
}

/// Resolves one template string: a whole-string `${path}` substitutes the
/// typed value; otherwise the parts concatenate, references stringified
/// (strings raw, every other value as JSON).
fn resolve_template(template: &str, view: &Value) -> Result<Value, String> {
    let parts = parse_template(template)?;
    if let [TemplatePart::Ref(path)] = parts.as_slice() {
        return template_path(view, path).cloned().ok_or_else(|| {
            format!("the template path `{path}` is missing from the execution view")
        });
    }
    let mut out = String::new();
    for part in parts {
        match part {
            TemplatePart::Lit(text) => out.push_str(&text),
            TemplatePart::Ref(path) => {
                let value = template_path(view, &path).ok_or_else(|| {
                    format!("the template path `{path}` is missing from the execution view")
                })?;
                match value {
                    Value::String(text) => out.push_str(text),
                    other => out.push_str(
                        &serde_json::to_string(other)
                            .map_err(|e| format!("the template value at `{path}`: {e}"))?,
                    ),
                }
            }
        }
    }
    Ok(Value::String(out))
}

/// Resolves every string inside a params value, recursively; non-strings
/// pass through untouched.
fn resolve_templates(value: &Value, view: &Value) -> Result<Value, String> {
    match value {
        Value::String(text) => resolve_template(text, view),
        Value::Array(items) => items
            .iter()
            .map(|item| resolve_templates(item, view))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(map) => map
            .iter()
            .map(|(key, item)| Ok((key.clone(), resolve_templates(item, view)?)))
            .collect::<Result<serde_json::Map<_, _>, String>>()
            .map(Value::Object),
        other => Ok(other.clone()),
    }
}

/// The deterministic pre-effect failure record of a step whose templates do
/// not resolve: a business-terminal failure, never an engine retry.
fn template_failure(step_id: &str, step_execution_id: Uuid, error: String) -> StepRecordOut {
    StepRecordOut {
        step_id: step_id.to_string(),
        step_execution_id,
        status: StepStatus::Failed,
        output: json!({ "error": format!("the step's templates did not resolve: {error}") }),
        attempt: 1,
    }
}

/// Either keep running the step list, or stop the execution with a terminal
/// business outcome.
enum Flow {
    /// The list finished (or a branch did) without a terminal outcome.
    Continue,
    /// The execution is over with this outcome.
    Terminal(ExecutionOutcome),
}

impl Flow {
    fn terminal(
        input: &InterpretInput,
        ctx: &BTreeMap<String, StepRecordOut>,
        status: OutcomeStatus,
        error: Option<String>,
    ) -> Self {
        Flow::Terminal(ExecutionOutcome {
            execution_id: input.execution_id.clone(),
            status,
            context: view(input, ctx),
            error,
        })
    }
}

async fn interpret(
    input: InterpretInput,
    deps: Arc<InterpreterDeps>,
    self_slot: Arc<OnceLock<InterpreterRef>>,
) -> Result<ExecutionOutcome, Error<StepFailure>> {
    let mut ctx = BTreeMap::<String, StepRecordOut>::new();
    let outcome =
        match run_steps(&input.definition.steps, &input, &deps, &self_slot, &mut ctx).await? {
            Flow::Continue => ExecutionOutcome {
                execution_id: input.execution_id.clone(),
                status: OutcomeStatus::Completed,
                context: view(&input, &ctx),
                error: None,
            },
            Flow::Terminal(outcome) => outcome,
        };
    emit_completed(&input, &outcome, &deps).await?;
    Ok(outcome)
}

/// Publishes the `workflows.v0.execution.completed` lifecycle event as the
/// execution's last journaled step — replay-safe (recorded once).
async fn emit_completed(
    input: &InterpretInput,
    outcome: &ExecutionOutcome,
    deps: &Arc<InterpreterDeps>,
) -> Result<(), Error<StepFailure>> {
    let payload = ExecutionCompleted {
        execution_id: input.execution_id.clone(),
        status: outcome.status,
        error: outcome.error.clone(),
        correlation_id: input.correlation_id,
        causation_id: input.causation_id,
    };
    let subject =
        aioverload_events::subject::Subject::new("workflows", Version::V0, "execution.completed")
            .map_err(|e| Error::Application(StepFailure(format!("the completion subject: {e}"))))?;
    let bus = deps.bus.clone();
    let completion_id = ids::completion_event_id(&input.execution_id);
    let status = outcome.status;
    let execution_id = input.execution_id.clone();
    dbos::step("emit:outcome", move || {
        let bus = bus.clone();
        let payload = payload.clone();
        let subject = subject.clone();
        let execution_id = execution_id.clone();
        async move {
            let mut envelope = EventEnvelope::new("workflows-service", payload);
            envelope.id = completion_id;
            bus.publish(&subject, &envelope)
                .await
                .map_err(|e| StepFailure(format!("the completion event failed: {e}")))?;
            // the terminal line follows the publish, inside the journaled step:
            // a recovered workflow replays the recorded result and never repeats
            // it, and a publish that failed and was retried logged nothing — a
            // retry is not a new terminal fact
            crate::events::log_terminal(&execution_id, status);
            Ok(())
        }
    })
    .await?;
    Ok(())
}

fn record(
    ctx: &mut BTreeMap<String, StepRecordOut>,
    execution_id: &str,
    step_id: &str,
    status: StepStatus,
    output: Value,
) -> StepRecordOut {
    let record = StepRecordOut {
        step_id: step_id.to_string(),
        step_execution_id: ids::step_execution_id(execution_id, step_id),
        status,
        output,
        attempt: 1,
    };
    ctx.insert(step_id.to_string(), record.clone());
    record
}

async fn run_steps(
    steps: &[StepDefinition],
    input: &InterpretInput,
    deps: &Arc<InterpreterDeps>,
    self_slot: &Arc<OnceLock<InterpreterRef>>,
    ctx: &mut BTreeMap<String, StepRecordOut>,
) -> Result<Flow, Error<StepFailure>> {
    for step in steps {
        match &step.kind {
            StepKind::Agent { agent } => {
                let record = run_agent_step(step, agent, input, deps, ctx).await?;
                if record.status == StepStatus::Failed {
                    return Ok(Flow::terminal(
                        input,
                        ctx,
                        OutcomeStatus::Failed,
                        record.output["error"].as_str().map(str::to_string),
                    ));
                }
            }
            StepKind::Action { action } => {
                let record = run_action_step(step, action, input, deps, ctx).await?;
                if record.status == StepStatus::Failed {
                    return Ok(Flow::terminal(
                        input,
                        ctx,
                        OutcomeStatus::Failed,
                        record.output["error"].as_str().map(str::to_string),
                    ));
                }
            }
            StepKind::Wait { wait } => match wait {
                WaitSpec::Timer { duration_secs } => {
                    dbos::sleep::<StepFailure>(Duration::from_secs(*duration_secs)).await?;
                    record(
                        ctx,
                        &input.execution_id,
                        &step.id,
                        StepStatus::Success,
                        json!({ "waited_secs": duration_secs }),
                    );
                }
                WaitSpec::Event { topic } => {
                    let timeout = Duration::from_secs(step.timeout_secs.unwrap_or(300));
                    let received: Option<Value> = dbos::recv(Some(topic.as_str()), timeout).await?;
                    match received {
                        Some(event) => {
                            record(
                                ctx,
                                &input.execution_id,
                                &step.id,
                                StepStatus::Success,
                                event,
                            );
                        }
                        None => {
                            record(
                                ctx,
                                &input.execution_id,
                                &step.id,
                                StepStatus::TimedOut,
                                json!({ "topic": topic, "timeout_secs": step.timeout_secs }),
                            );
                            return Ok(Flow::terminal(
                                input,
                                ctx,
                                OutcomeStatus::TimedOut,
                                Some(format!(
                                    "the wait for `{topic}` timed out after {}s",
                                    step.timeout_secs.unwrap_or(300)
                                )),
                            ));
                        }
                    }
                }
            },
            StepKind::Approval { approval } => {
                let topic = format!("approval:{}", step.id);
                let timeout = Duration::from_secs(step.timeout_secs.unwrap_or(3600));
                let decision: Option<ApprovalSignal> =
                    dbos::recv(Some(topic.as_str()), timeout).await?;
                match decision {
                    None => {
                        record(
                            ctx,
                            &input.execution_id,
                            &step.id,
                            StepStatus::TimedOut,
                            json!({ "approver": approval.approver, "timeout_secs": step.timeout_secs }),
                        );
                        return Ok(Flow::terminal(
                            input,
                            ctx,
                            OutcomeStatus::TimedOut,
                            Some(format!("the approval `{}` timed out", step.id)),
                        ));
                    }
                    Some(decision) if decision.approved => {
                        record(
                            ctx,
                            &input.execution_id,
                            &step.id,
                            StepStatus::Approved,
                            serde_json::to_value(&decision)
                                .map_err(|e| Error::Application(StepFailure(e.to_string())))?,
                        );
                    }
                    Some(decision) => {
                        record(
                            ctx,
                            &input.execution_id,
                            &step.id,
                            StepStatus::Rejected,
                            serde_json::to_value(&decision)
                                .map_err(|e| Error::Application(StepFailure(e.to_string())))?,
                        );
                        return Ok(Flow::terminal(
                            input,
                            ctx,
                            OutcomeStatus::Rejected,
                            Some(format!("the approval `{}` was rejected", step.id)),
                        ));
                    }
                }
            }
            StepKind::Condition { condition } => {
                let branch = if eval_condition(&condition.condition, &view(input, ctx)) {
                    &condition.then
                } else {
                    &condition.otherwise
                };
                match Box::pin(run_steps(branch, input, deps, self_slot, ctx)).await? {
                    Flow::Continue => {}
                    terminal @ Flow::Terminal(_) => return Ok(terminal),
                }
            }
            StepKind::Parallel { parallel } => {
                let reference = self_slot.get().ok_or_else(|| {
                    Error::Application(StepFailure(
                        "the interpreter self-reference is not set".to_string(),
                    ))
                })?;
                let parallel_seid = ids::step_execution_id(&input.execution_id, &step.id);
                let mut handles = Vec::new();
                for (index, branch) in parallel.branches.iter().enumerate() {
                    let child_id = format!("{}.par.{}.{}", input.execution_id, step.id, index);
                    let child_input = InterpretInput {
                        execution_id: child_id.clone(),
                        workflow_execution_id: input.workflow_execution_id,
                        definition: WorkflowDefinition {
                            name: format!("{}-par-{}", input.definition.name, index),
                            version: input.definition.version,
                            deadline_secs: None,
                            steps: branch.clone(),
                        },
                        resolved: input.resolved.clone(),
                        correlation_id: input.correlation_id,
                        causation_id: parallel_seid,
                        job_id: input.job_id,
                        initiator_id: input.initiator_id,
                        input: view(input, ctx),
                    };
                    let handle = reference
                        .start_with(
                            child_input,
                            StartOptions {
                                workflow_id: Some(&child_id),
                                ..Default::default()
                            },
                        )
                        .await?;
                    handles.push(handle);
                }
                let child_ids: Vec<&str> =
                    handles.iter().map(|handle| handle.workflow_id()).collect();
                dbos::join_workflows(&child_ids).await?;
                let mut branch_outcomes = Vec::new();
                for handle in handles {
                    branch_outcomes.push(handle.result().await?);
                }
                let failed: Vec<&ExecutionOutcome> = branch_outcomes
                    .iter()
                    .filter(|outcome| outcome.status != OutcomeStatus::Completed)
                    .collect();
                let output = serde_json::to_value(&branch_outcomes)
                    .map_err(|e| Error::Application(StepFailure(e.to_string())))?;
                if failed.is_empty() {
                    record(
                        ctx,
                        &input.execution_id,
                        &step.id,
                        StepStatus::Success,
                        output,
                    );
                } else {
                    record(
                        ctx,
                        &input.execution_id,
                        &step.id,
                        StepStatus::Failed,
                        output,
                    );
                    return Ok(Flow::terminal(
                        input,
                        ctx,
                        OutcomeStatus::Failed,
                        Some(format!(
                            "{} parallel branch(es) of `{}` did not complete",
                            failed.len(),
                            step.id
                        )),
                    ));
                }
            }
            StepKind::Subworkflow { subworkflow } => {
                let reference = self_slot.get().ok_or_else(|| {
                    Error::Application(StepFailure(
                        "the interpreter self-reference is not set".to_string(),
                    ))
                })?;
                let key = format!("{}@{}", subworkflow.name, subworkflow.version);
                let definition = input.resolved.get(&key).cloned().ok_or_else(|| {
                    Error::Application(StepFailure(format!(
                        "the subworkflow `{key}` is not pinned in the input"
                    )))
                })?;
                let child_id = format!("{}.sub.{}", input.execution_id, step.id);
                let child_input = InterpretInput {
                    execution_id: child_id.clone(),
                    workflow_execution_id: input.workflow_execution_id,
                    definition,
                    resolved: input.resolved.clone(),
                    correlation_id: input.correlation_id,
                    causation_id: ids::step_execution_id(&input.execution_id, &step.id),
                    job_id: input.job_id,
                    initiator_id: input.initiator_id,
                    input: subworkflow.input.clone(),
                };
                let handle = reference
                    .start_with(
                        child_input,
                        StartOptions {
                            workflow_id: Some(&child_id),
                            ..Default::default()
                        },
                    )
                    .await?;
                let outcome = handle.result().await?;
                let status = if outcome.status == OutcomeStatus::Completed {
                    StepStatus::Success
                } else {
                    StepStatus::Failed
                };
                let failed = outcome.status != OutcomeStatus::Completed;
                let output = serde_json::to_value(&outcome)
                    .map_err(|e| Error::Application(StepFailure(e.to_string())))?;
                record(ctx, &input.execution_id, &step.id, status, output);
                if failed {
                    return Ok(Flow::terminal(
                        input,
                        ctx,
                        OutcomeStatus::Failed,
                        Some(format!("the subworkflow `{key}` did not complete")),
                    ));
                }
            }
        }
    }
    Ok(Flow::Continue)
}

/// Runs an `action` step: publish the guarded connector command and wait
/// for the correlated outcome, inside one engine step. A retry or a
/// recovery re-derives the *same* envelope id, so the executor's journal
/// deduplicates the re-delivery instead of re-executing the effect.
async fn run_action_step(
    step: &StepDefinition,
    action: &crate::definition::ActionSpec,
    input: &InterpretInput,
    deps: &Arc<InterpreterDeps>,
    ctx: &mut BTreeMap<String, StepRecordOut>,
) -> Result<StepRecordOut, Error<StepFailure>> {
    let step_execution_id = ids::step_execution_id(&input.execution_id, &step.id);
    let timeout = Duration::from_secs(step.timeout_secs.unwrap_or(30));
    let max_attempts = step.attempts.unwrap_or(1);
    let deps = deps.clone();
    let step_id = step.id.clone();
    let action = action.clone();
    let execution_id = input.execution_id.clone();
    let correlation_id = input.correlation_id;
    let context = view(input, ctx);
    let record = dbos::step_with(
        &format!("step:{step_id}"),
        StepOptions {
            max_attempts,
            interval: Duration::from_millis(200),
            ..Default::default()
        },
        move || {
            let deps = deps.clone();
            let action = action.clone();
            let execution_id = execution_id.clone();
            let context = context.clone();
            let step_id = step_id.clone();
            async move {
                let attempt = dbos::step_status()
                    .map(|status| status.current_attempt())
                    .unwrap_or(1);
                // the params' templates resolve before anything is published:
                // a missing path is a deterministic pre-effect failure
                let mut action = action;
                action.params = match resolve_templates(&action.params, &context) {
                    Ok(params) => params,
                    Err(error) => {
                        return Ok(template_failure(&step_id, step_execution_id, error));
                    }
                };
                let outcome = effects::invoke_action(
                    &deps,
                    &execution_id,
                    &step_id,
                    &action,
                    &context,
                    correlation_id,
                    timeout,
                )
                .await
                .map_err(|e| StepFailure(format!("the action effect failed: {e}")))?;
                let (status, output) = match outcome.status {
                    crate::contracts::EffectStatus::Success => {
                        (StepStatus::Success, outcome.result)
                    }
                    crate::contracts::EffectStatus::Error => (
                        StepStatus::Failed,
                        json!({ "error": outcome.error, "result": outcome.result }),
                    ),
                };
                Ok(StepRecordOut {
                    step_id,
                    step_execution_id,
                    status,
                    output,
                    attempt,
                })
            }
        },
    )
    .await;
    finish_effect_step(step, step_execution_id, max_attempts, record, ctx)
}

/// Runs an `agent` step through the launcher run face; the same retry and
/// recovery dedup discipline as an action step.
async fn run_agent_step(
    step: &StepDefinition,
    agent: &crate::definition::AgentSpec,
    input: &InterpretInput,
    deps: &Arc<InterpreterDeps>,
    ctx: &mut BTreeMap<String, StepRecordOut>,
) -> Result<StepRecordOut, Error<StepFailure>> {
    let step_execution_id = ids::step_execution_id(&input.execution_id, &step.id);
    let timeout = Duration::from_secs(step.timeout_secs.unwrap_or(300));
    let max_attempts = step.attempts.unwrap_or(1);
    let deps = deps.clone();
    // the terminal-failure stop needs the deps after the step closure
    // consumed its own clone
    let stop_deps = deps.clone();
    let step_id = step.id.clone();
    let agent = agent.clone();
    let execution_id = input.execution_id.clone();
    let workflow_execution_id = input.workflow_execution_id;
    let job_id = input.job_id;
    let correlation_id = input.correlation_id;
    let initiator_id = input.initiator_id;
    let prompt_view = view(input, ctx);
    let record = dbos::step_with(
        &format!("step:{step_id}"),
        StepOptions {
            max_attempts,
            interval: Duration::from_millis(200),
            ..Default::default()
        },
        move || {
            let deps = deps.clone();
            let agent = agent.clone();
            let execution_id = execution_id.clone();
            let step_id = step_id.clone();
            let prompt_view = prompt_view.clone();
            async move {
                let attempt = dbos::step_status()
                    .map(|status| status.current_attempt())
                    .unwrap_or(1);
                // the prompt's templates resolve before any run is created:
                // a missing path is a deterministic pre-effect failure
                let mut agent = agent;
                agent.prompt = match resolve_template(&agent.prompt, &prompt_view) {
                    Ok(Value::String(prompt)) => prompt,
                    Ok(other) => serde_json::to_string(&other)
                        .map_err(|e| StepFailure(format!("the resolved prompt: {e}")))?,
                    Err(error) => {
                        return Ok(template_failure(&step_id, step_execution_id, error));
                    }
                };
                // the workspace's templates resolve with the prompt's rules
                // (ADR-0026 §3): a missing path fails the step
                // deterministically before any effect
                if let Some(workspace) = &mut agent.workspace {
                    for field in [
                        &mut workspace.seed_key,
                        &mut workspace.seed_sha256,
                        &mut workspace.change_set_path,
                    ] {
                        let Some(template) = field else { continue };
                        match resolve_template(template, &prompt_view) {
                            Ok(Value::String(resolved)) => *template = resolved,
                            Ok(other) => {
                                *template = serde_json::to_string(&other).map_err(|e| {
                                    StepFailure(format!("the resolved workspace field: {e}"))
                                })?;
                            }
                            Err(error) => {
                                return Ok(template_failure(&step_id, step_execution_id, error));
                            }
                        }
                    }
                }
                let outcome = agent::run_agent(
                    &deps,
                    &agent,
                    job_id,
                    &execution_id,
                    workflow_execution_id,
                    &step_id,
                    correlation_id,
                    timeout,
                    initiator_id,
                )
                .await
                .map_err(|e| StepFailure(format!("the agent run failed: {e}")))?;
                let (status, output) = match outcome.outcome {
                    aioverload_events::lifecycle::RunOutcome::Succeeded => {
                        // the step record carries the captured assistant text
                        // when the run recorded one; a `${…text}` template
                        // over a text-less run fails deterministically
                        let mut output =
                            json!({ "run_id": outcome.run_id, "exit_code": outcome.exit_code });
                        if let Some(text) = &outcome.text {
                            output["text"] = json!(text);
                        }
                        // the change-set key rides the step output, never
                        // the bytes (ADR-0026 §3); a succeeded run without
                        // one omits it, and a `${…change_set_key}` template
                        // downstream fails deterministically — the defense
                        // in depth against a contract-violating record
                        if let Some(change_set_key) = &outcome.change_set_key {
                            output["change_set_key"] = json!(change_set_key);
                        }
                        (StepStatus::Success, output)
                    }
                    _ => (
                        StepStatus::Failed,
                        json!({ "error": "the agent run failed", "run_id": outcome.run_id, "exit_code": outcome.exit_code }),
                    ),
                };
                Ok(StepRecordOut {
                    step_id,
                    step_execution_id,
                    status,
                    output,
                    attempt,
                })
            }
        },
    )
    .await;
    // ADR-0026 §7: an agent step whose attempts are exhausted leaves its
    // run burning — stop it before the failure is recorded. The stop never
    // fires on a retryable attempt (a retried step re-attaches to the same
    // run) nor on a recorded business failure (the run is terminal then).
    if let Err(Error::Application(_)) = &record {
        stop_run_on_terminal_failure(&stop_deps, &step.id, step_execution_id).await?;
    }
    finish_effect_step(step, step_execution_id, max_attempts, record, ctx)
}

/// The interpreter's run-stop leg of ADR-0026 §7: when an agent step
/// reaches its terminal failure with the run still non-terminal, publish
/// the derived run stop before the failure is recorded — a timed-out
/// implementation run no longer burns until the agent finishes on its own.
/// Journaled as its own engine step, so a recovery replay never
/// republishes; best-effort, so the stop's failure never changes the
/// execution's outcome.
async fn stop_run_on_terminal_failure(
    deps: &Arc<InterpreterDeps>,
    step_id: &str,
    run_id: Uuid,
) -> Result<(), Error<StepFailure>> {
    let deps = deps.clone();
    dbos::step(&format!("stop:{step_id}"), move || {
        let deps = deps.clone();
        async move {
            // the run record decides: a terminal run needs no stop; an
            // unknown or unreadable one gets the benefit of the stop (a
            // stop for a run that never existed is a harmless refusal)
            let terminal = deps
                .launcher
                .run(run_id)
                .await
                .map(|view| view.is_terminal())
                .unwrap_or(false);
            if !terminal {
                effects::stop_run(&deps, run_id).await;
            }
            Ok::<(), Error<StepFailure>>(())
        }
    })
    .await?;
    Ok(())
}

/// The shared tail of an effect step: a deterministic application failure
/// after the retries are exhausted is a business-terminal step failure, not
/// an engine error; control signals (cancellation, shutdown) propagate.
fn finish_effect_step(
    step: &StepDefinition,
    step_execution_id: Uuid,
    max_attempts: u32,
    record: Result<StepRecordOut, Error<StepFailure>>,
    ctx: &mut BTreeMap<String, StepRecordOut>,
) -> Result<StepRecordOut, Error<StepFailure>> {
    let record = match record {
        Ok(record) => record,
        Err(Error::Application(failure)) => StepRecordOut {
            step_id: step.id.clone(),
            step_execution_id,
            status: StepStatus::Failed,
            output: json!({ "error": failure.0 }),
            attempt: max_attempts,
        },
        Err(other) => return Err(other),
    };
    ctx.insert(step.id.clone(), record.clone());
    Ok(record)
}

/// The start-face's input assembly: resolves the transitive subworkflow
/// references against the registry and freezes everything into the pinned
/// workflow input.
///
/// # Errors
///
/// Returns the first unresolvable reference.
#[allow(clippy::too_many_arguments)]
pub async fn pin_input(
    store: &crate::store::Store,
    execution_id: &str,
    definition: &WorkflowDefinition,
    input: Value,
    job_id: Option<Uuid>,
    correlation_id: Uuid,
    causation_id: Uuid,
    initiator_id: Option<Uuid>,
) -> SharedResult<InterpretInput> {
    let mut resolved = BTreeMap::new();
    let mut queue: Vec<String> = definition.subworkflow_refs();
    while let Some(key) = queue.pop() {
        if resolved.contains_key(&key) {
            continue;
        }
        let (name, version) = key
            .split_once('@')
            .ok_or_else(|| format!("bad subworkflow key `{key}`"))?;
        let sub = store
            .get_definition(name, version.parse()?)
            .await?
            .ok_or_else(|| format!("the subworkflow `{key}` is not published"))?;
        queue.extend(sub.subworkflow_refs());
        resolved.insert(key, sub);
    }
    definition.validate(Some(&resolved)).map_err(|e| e.0)?;
    let workflow_execution_id: Uuid = execution_id
        .parse()
        .map_err(|_| format!("the execution id `{execution_id}` must be a UUID"))?;
    Ok(InterpretInput {
        execution_id: execution_id.to_string(),
        workflow_execution_id,
        definition: definition.clone(),
        resolved,
        correlation_id,
        causation_id,
        job_id,
        initiator_id,
        input,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template_view() -> Value {
        json!({
            "input": {"repository": "octo/hello", "issue_number": 7, "count": 3},
            "steps": {"triage": {"status": "success", "output": {"text": "looks good", "run_id": "r-1"}}}
        })
    }

    #[test]
    fn template_resolution_whole_string_substitutes_the_typed_value() {
        let view = template_view();
        assert_eq!(
            resolve_template("${input.issue_number}", &view).unwrap(),
            json!(7)
        );
        assert_eq!(
            resolve_template("${steps.triage.output.text}", &view).unwrap(),
            json!("looks good")
        );
        // a present null is a value, not a missing path
        let with_null = json!({"input": {"note": null}});
        assert_eq!(
            resolve_template("${input.note}", &with_null).unwrap(),
            Value::Null
        );
    }

    #[test]
    fn template_resolution_embedded_references_stringify() {
        let view = template_view();
        assert_eq!(
            resolve_template(
                "issue ${input.issue_number} on ${input.repository}: ${steps.triage.output.text}",
                &view
            )
            .unwrap(),
            json!("issue 7 on octo/hello: looks good")
        );
        // a non-string value embedded in prose renders as JSON
        assert_eq!(
            resolve_template("count=${input.count}", &view).unwrap(),
            json!("count=3")
        );
    }

    #[test]
    fn template_resolution_escape_yields_a_literal_reference() {
        let view = template_view();
        assert_eq!(
            resolve_template("$${input.issue_number}", &view).unwrap(),
            json!("${input.issue_number}")
        );
        assert_eq!(
            resolve_template("a $${x} and ${input.repository}", &view).unwrap(),
            json!("a ${x} and octo/hello")
        );
        // a lone dollar is literal
        assert_eq!(
            resolve_template("cost: $5", &view).unwrap(),
            json!("cost: $5")
        );
    }

    #[test]
    fn template_resolution_missing_path_fails_deterministically() {
        let view = template_view();
        let error =
            resolve_template("${steps.triage.output.text}", &json!({"steps": {}})).unwrap_err();
        assert!(error.contains("steps.triage.output.text"), "{error}");
        let error = resolve_template("${input.ghost}", &view).unwrap_err();
        assert!(error.contains("input.ghost"), "{error}");
        // malformed templates are errors too, never silent literals
        assert!(resolve_template("${input.", &view).is_err());
        assert!(resolve_template("${}", &view).is_err());
        assert!(resolve_template("${input..x}", &view).is_err());
    }

    #[test]
    fn template_resolution_walks_params_recursively() {
        let view = template_view();
        let params = json!({
            "repository": "${input.repository}",
            "issue_number": "${input.issue_number}",
            "body": "Triage: ${steps.triage.output.text}",
            "nested": {"labels": ["${input.repository}"], "n": 1},
            "untouched": true
        });
        assert_eq!(
            resolve_templates(&params, &view).unwrap(),
            json!({
                "repository": "octo/hello",
                "issue_number": 7,
                "body": "Triage: looks good",
                "nested": {"labels": ["octo/hello"], "n": 1},
                "untouched": true
            })
        );
    }
}
