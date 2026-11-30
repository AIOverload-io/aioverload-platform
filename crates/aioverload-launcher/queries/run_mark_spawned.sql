-- The harness spawned: the environment (and the session, for ours) persist,
-- and the run enters `running`.
UPDATE runs
SET env_id = $2, session_id = $3, status = 'running',
    started_at = now(), updated_at = now()
WHERE id = $1
RETURNING id
