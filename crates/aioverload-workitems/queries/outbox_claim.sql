-- Atomically lease a bounded batch of unpublished rows in (created_at, id)
-- order, skipping rows locked by concurrent worker relays (FOR UPDATE SKIP
-- LOCKED). The outer ORDER BY is required: UPDATE .. RETURNING alone does
-- not preserve the subquery's order.
WITH claimed AS (
    UPDATE workitems_outbox
    SET owner_replica_id = $2,
        claim_id = $3,
        lease_until = now() + $4 * interval '1 millisecond',
        attempts = attempts + 1
    WHERE id IN (
        SELECT id
        FROM workitems_outbox
        WHERE published_at IS NULL
          AND (lease_until IS NULL OR lease_until <= now())
        ORDER BY created_at, id
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    )
    RETURNING id, subject, envelope, claim_id, created_at
)
SELECT id, subject, envelope, claim_id
FROM claimed
ORDER BY created_at, id
