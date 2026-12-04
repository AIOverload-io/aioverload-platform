-- The workflow coordinates of an agent step's run (ADR-0017): the Job, the
-- WorkflowExecution and the StepExecution the run works for. Coordinates
-- only — the launcher holds no orchestration logic. All three are set
-- together or all NULL (an ordinary launch).
ALTER TABLE runs
    ADD COLUMN job_id uuid,
    ADD COLUMN workflow_execution_id uuid,
    ADD COLUMN step_execution_id uuid;

-- The step→Run linkage lookup: every run of one workflow execution, and the
-- run of one step.
CREATE INDEX runs_workflow_execution_id_idx ON runs (workflow_execution_id);
CREATE INDEX runs_step_execution_id_idx ON runs (step_execution_id);
