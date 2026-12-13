-- Claim one deterministic scheduled tick: first writer wins, or an expired
-- uncompleted claim is reclaimed. A completed tick never matches again.
INSERT INTO connector_scheduled_ticks (job_name, tick_id, owner_replica_id, lease_until, attempts)
VALUES ($1, $2, $3, now() + $4 * interval '1 millisecond', 1)
ON CONFLICT (job_name, tick_id) DO UPDATE
SET owner_replica_id = EXCLUDED.owner_replica_id,
    lease_until = EXCLUDED.lease_until,
    attempts = connector_scheduled_ticks.attempts + 1
WHERE connector_scheduled_ticks.completed_at IS NULL
  AND (
      connector_scheduled_ticks.lease_until <= now()
      OR connector_scheduled_ticks.owner_replica_id = EXCLUDED.owner_replica_id
  )
RETURNING job_name
