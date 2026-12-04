-- The command failed after being claimed: transient failures are retried
-- by the next redelivery, terminal ones replay as-is. Only an in-flight
-- command may fail.
UPDATE run_commands
SET status = $2, error = $3, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress'
RETURNING command_id
