-- Release a failed uncompleted tick so a retry can claim it immediately.
UPDATE connector_scheduled_ticks
SET lease_until = now()
WHERE job_name = $1
  AND tick_id = $2
  AND owner_replica_id = $3
  AND completed_at IS NULL
RETURNING job_name
