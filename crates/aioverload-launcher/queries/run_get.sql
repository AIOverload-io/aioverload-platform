-- One run with every recorded field.
SELECT id, owner_id, harness, harness_kind, prompt, status, env_id, session_id,
       agent_id, delegation_id, exit_code, error, created_at, updated_at,
       started_at, finished_at, job_id, workflow_execution_id, step_execution_id
FROM runs
WHERE id = $1
