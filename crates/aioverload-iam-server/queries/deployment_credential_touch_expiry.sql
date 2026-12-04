-- Renewal records the fresh JWT exp (the revocation-pruning horizon). No row
-- returned means the binding was revoked concurrently — the renewal must fail.
UPDATE deployment_credentials
SET expires_at = $2
WHERE deployment_id = $1 AND revoked_at IS NULL
RETURNING deployment_id
