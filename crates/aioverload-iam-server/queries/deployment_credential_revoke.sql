-- First writer wins: no row returned means the binding was already revoked;
-- the original revocation time is never moved.
UPDATE deployment_credentials
SET revoked_at = now()
WHERE deployment_id = $1 AND revoked_at IS NULL
RETURNING revoked_at
