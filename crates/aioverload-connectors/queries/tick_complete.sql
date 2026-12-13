-- Complete one scheduled tick once, only under its current owner.
UPDATE connector_scheduled_ticks
SET completed_at = now(),
    lease_until = now()
WHERE job_name = $1
  AND tick_id = $2
  AND owner_replica_id = $3
  AND completed_at IS NULL
RETURNING job_name
