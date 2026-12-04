-- Crash recovery for commands whose effect is safe to re-run (stop): an
-- in_progress row past its lease lost its executor, and re-running never
-- doubles the effect, so the redelivery takes it over. Exactly one
-- concurrent redelivery wins.
UPDATE session_commands
SET status = 'in_progress', error = NULL, updated_at = now(),
    lease_until = now() + make_interval(secs => $2)
WHERE command_id = $1 AND status = 'in_progress' AND lease_until < now()
RETURNING command_id
