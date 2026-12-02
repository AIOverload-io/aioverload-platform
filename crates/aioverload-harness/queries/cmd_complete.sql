-- Record the command's result: replayed verbatim on every redelivery.
-- Zero rows updated means the row was reconciled while the executor was
-- still running — the executor must report its outcome as lost rather
-- than overwrite the honest terminal failure.
UPDATE session_commands
SET status = 'completed', result = $2, error = NULL, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress'
RETURNING command_id
