-- A terminal transition: succeeded, failed or stopped, with the exit code
-- and the error the pipeline ended with. Only a non-terminal run can
-- transition: a run already closed by a stop (or a racing finalizer) is
-- left alone — the monitor's late finish is then a no-op, not an error.
UPDATE runs
SET status = $2, exit_code = $3, error = $4,
    finished_at = now(), updated_at = now()
WHERE id = $1 AND status NOT IN ('succeeded', 'failed', 'stopped')
RETURNING id
