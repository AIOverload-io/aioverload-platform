-- Every run still in flight (or dangling), for the boot reconciler: the store
-- is the source of truth a crashed launcher resumes from. `stopping` is
-- non-terminal: a stop the crashed launcher left mid-way closes here.
SELECT id, owner_id, harness, harness_kind, prompt, status, env_id, session_id,
       agent_id, delegation_id, exit_code, error, created_at, updated_at,
       started_at, finished_at, job_id, workflow_execution_id, step_execution_id
FROM runs
WHERE status IN ('launching', 'running', 'stopping')
ORDER BY created_at
