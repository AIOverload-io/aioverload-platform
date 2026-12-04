-- WorkflowExecution↔Job cardinality (ADR-0017): one Job owns exactly one
-- WorkflowExecution — a new full-execution request creates a new Job, never
-- a second execution against the same one.
CREATE UNIQUE INDEX executions_job_id_key ON executions (job_id) WHERE job_id IS NOT NULL;
