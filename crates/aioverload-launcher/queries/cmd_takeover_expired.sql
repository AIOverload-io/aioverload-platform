-- The crash-reconcile claim: an in_progress row past its lease lost its
-- executor; exactly one redelivery takes it over to reconcile it against
-- the run row (the service decides: adopt the terminal run, retry a stop,
-- or fail the command honestly). The row stays in_progress under a fresh
-- lease while the winner reconciles.
UPDATE run_commands
SET updated_at = now(),
    lease_until = now() + make_interval(secs => $2)
WHERE command_id = $1 AND status = 'in_progress' AND lease_until < now()
RETURNING command_id
