-- Claim the unconfirmed environment destroy of one terminal run before
-- touching the engine: either the run's current owner (retrying its own
-- failed finalize/stop destroy) or any replica when the run holds no
-- active lease (terminal runs clear lease_until, so a crashed finalizer's
-- sweep is immediately adoptable). Bumps the epoch so a racing stale
-- finalizer cannot confirm the destroy afterward.
UPDATE runs
SET owner_replica_id = $2,
    fencing_epoch = fencing_epoch + 1,
    lease_until = now() + $3 * interval '1 millisecond'
WHERE id = $1
  AND status IN ('succeeded', 'failed', 'stopped')
  AND env_id IS NOT NULL
  AND NOT env_destroyed
  AND (owner_replica_id = $2 OR lease_until IS NULL OR lease_until <= now())
RETURNING env_id, fencing_epoch
