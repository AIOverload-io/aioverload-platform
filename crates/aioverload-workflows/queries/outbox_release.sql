-- Release a failed publish so a later pass retries it after the backoff.
UPDATE workflows_outbox
SET lease_until = now() + $3 * interval '1 millisecond'
WHERE id = $1
  AND claim_id = $2
  AND published_at IS NULL
RETURNING id
