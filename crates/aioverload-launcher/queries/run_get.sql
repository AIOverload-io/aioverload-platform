-- One run with every recorded field.
SELECT id, owner_id, harness, harness_kind, prompt, status, env_id, session_id,
       agent_id, delegation_id, exit_code, error, created_at, updated_at,
       started_at, finished_at
FROM runs
WHERE id = $1
