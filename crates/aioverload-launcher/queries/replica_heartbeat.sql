-- Renew this process incarnation's replica identity lease. Zero rows
-- means the identity was lost (or released), so the caller shuts down
-- rather than running unfenced.
UPDATE launcher_replicas
SET lease_until = now() + $4 * interval '1 millisecond',
    updated_at = now()
WHERE replica_id = $1
  AND boot_id = $2
  AND fencing_epoch = $3
RETURNING replica_id
