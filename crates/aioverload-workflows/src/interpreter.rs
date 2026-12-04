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
    dbos::step("emit:outcome", move || {
        let bus = bus.clone();
        let payload = payload.clone();
        let subject = subject.clone();
        async move {
            let mut envelope = EventEnvelope::new("workflows-service", payload);
            envelope.id = completion_id;
            bus.publish(&subject, &envelope)
                .await
                .map_err(|e| StepFailure(format!("the completion event failed: {e}")))?;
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
    let step_id = step.id.clone();
    let agent = agent.clone();
    let execution_id = input.execution_id.clone();
    let workflow_execution_id = input.workflow_execution_id;
    let job_id = input.job_id;
    let correlation_id = input.correlation_id;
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
            async move {
                let attempt = dbos::step_status()
                    .map(|status| status.current_attempt())
                    .unwrap_or(1);
                let outcome = agent::run_agent(
                    &deps,
                    &agent,
                    job_id,
                    &execution_id,
                    workflow_execution_id,
                    &step_id,
                    correlation_id,
                    timeout,
                )
                .await
                .map_err(|e| StepFailure(format!("the agent run failed: {e}")))?;
                let (status, output) = match outcome.outcome {
                    aioverload_events::lifecycle::RunOutcome::Succeeded => (
                        StepStatus::Success,
                        json!({ "run_id": outcome.run_id, "exit_code": outcome.exit_code }),
                    ),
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
    finish_effect_step(step, step_execution_id, max_attempts, record, ctx)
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
pub async fn pin_input(
    store: &crate::store::Store,
    execution_id: &str,
    definition: &WorkflowDefinition,
    input: Value,
    job_id: Option<Uuid>,
    correlation_id: Uuid,
    causation_id: Uuid,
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
        input,
    })
}
