-- A terminal transition: succeeded, failed or stopped, with the exit code
-- and the error the pipeline ended with. Only a non-terminal run can
-- transition, and from `stopping` only the claiming stop's `stopped` may
-- land: the monitor's racing finalize is refused, so exactly one terminal
-- transition ever happens and its winner owns the cleanup — a late finish
-- is then a no-op, not an error.
UPDATE runs
SET status = $2, exit_code = $3, error = $4,
    finished_at = now(), updated_at = now()
WHERE id = $1
  AND (status IN ('launching', 'running') OR (status = 'stopping' AND $2 = 'stopped'))
RETURNING id
