-- A terminal transition: succeeded, failed or stopped, with the exit code
-- and the error the pipeline ended with. Only the current
-- (owner_replica_id, fencing_epoch) on a non-terminal run can transition,
-- and from `stopping` only the claiming stop's `stopped` may land: the
-- monitor's racing finalize and any stale-epoch owner are refused, so
-- exactly one terminal transition ever happens and its winner owns the
-- cleanup. A terminal run holds no active lease (`lease_until = NULL`).
UPDATE runs
SET status = $2, exit_code = $3, error = $4,
    lease_until = NULL,
    finished_at = now(), updated_at = now()
WHERE id = $1
  AND owner_replica_id = $5
  AND fencing_epoch = $6
  AND (status IN ('launching', 'running') OR (status = 'stopping' AND $2 = 'stopped'))
RETURNING id, session_id, agent_id, harness, env_id, started_at, created_at
