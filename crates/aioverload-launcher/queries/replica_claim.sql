-- Claim this replica's stable identity for one process incarnation
-- (`boot_id`). A live holder's lease cannot be taken over: the caller
-- retries until a crashed predecessor's lease expires (or fails boot if a
-- live duplicate keeps renewing it), while a clean release or an expired
-- lease is adopted immediately with fencing_epoch + 1.
INSERT INTO launcher_replicas (replica_id, boot_id, lease_until, fencing_epoch, updated_at)
VALUES ($1, $2, now() + $3 * interval '1 millisecond', 1, now())
ON CONFLICT (replica_id) DO UPDATE
SET boot_id = EXCLUDED.boot_id,
    lease_until = EXCLUDED.lease_until,
    fencing_epoch = launcher_replicas.fencing_epoch + 1,
    updated_at = now()
WHERE launcher_replicas.lease_until <= now()
   OR launcher_replicas.boot_id = EXCLUDED.boot_id
RETURNING fencing_epoch
