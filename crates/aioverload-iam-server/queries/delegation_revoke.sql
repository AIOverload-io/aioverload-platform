-- Revoke one delegation, first writer wins: an already-revoked delegation
-- keeps its original revocation time, so a duplicate call is an idempotent
-- no-op (no row returned) and the recorded revocation never moves.
UPDATE delegations
SET revoked_at = now()
WHERE id = $1
  AND revoked_at IS NULL
RETURNING revoked_at
