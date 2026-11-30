-- The audit trail, newest first, with optional filters.
SELECT id, occurred_at, kind, action, resource, principal_id, reason, source, context
FROM audit_events
WHERE ($1::text IS NULL OR kind = $1)
  AND ($2::uuid IS NULL OR principal_id = $2)
  AND ($3::text IS NULL OR action = $3)
  AND ($4::timestamptz IS NULL OR occurred_at >= $4)
ORDER BY occurred_at DESC
LIMIT $5 OFFSET $6
