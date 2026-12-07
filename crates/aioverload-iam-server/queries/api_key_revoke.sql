-- Revoke one API key, first writer wins: an already-revoked key keeps its
-- original revocation time, so a duplicate call is an idempotent no-op
-- (no row returned) and the recorded revocation never moves.
UPDATE api_keys
SET revoked_at = now()
WHERE id = $1
  AND revoked_at IS NULL
RETURNING revoked_at
