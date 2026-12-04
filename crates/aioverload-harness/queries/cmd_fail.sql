-- Record a failure of an in-flight command: transient (the next redelivery
-- takes over and re-runs) or terminal (replayed as-is, never re-run).
-- Zero rows updated is valid: a row no longer in flight makes the failure
-- moot.
UPDATE session_commands
SET status = CASE WHEN $2 THEN 'failed_transient' ELSE 'failed_terminal' END,
    error = $3, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress'
RETURNING command_id
