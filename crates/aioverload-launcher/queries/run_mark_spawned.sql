-- The harness spawned: the environment (and the session, for ours) persist,
-- and the run enters `running` — only from `launching`: a stop that claimed
-- the run underneath the spawn refuses the transition, and the launch then
-- destroys the environment it created (the stop saw none to destroy).
UPDATE runs
SET env_id = $2, session_id = $3, status = 'running',
    started_at = now(), updated_at = now()
WHERE id = $1 AND status = 'launching'
RETURNING id
