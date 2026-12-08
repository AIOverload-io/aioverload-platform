-- Revoke scopes from a principal. Revoking a scope the principal does not
-- hold deletes nothing — a replay no-op, never an error. The revocation
-- takes effect at the very next decision: every freshness path reads scopes
-- per request, and the delegation-scope intersection narrows every
-- delegation the principal minted.
DELETE FROM principal_scopes
WHERE principal_id = $1
  AND scope = ANY($2::text[])
