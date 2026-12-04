-- Crash reconciliation for commands whose effect must never silently
-- re-run (create, message): an in_progress row past its lease lost its
-- executor and the outcome is honestly unknown, so it becomes a terminal
-- failure — the caller retries under a new command id.
UPDATE session_commands
SET status = 'failed_terminal', error = $2, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress' AND lease_until < now()
RETURNING command_id
