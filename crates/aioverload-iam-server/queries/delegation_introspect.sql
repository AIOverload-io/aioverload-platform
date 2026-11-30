-- One delegation with every field the introspection route surfaces: the
-- parties, the scopes, the whole lifetime. Serves both the read handler and
-- the guard's resource attribute resolver behind the same truth.
SELECT
    d.id,
    d.agent_id,
    d.delegator_id,
    d.scopes,
    d.issued_at,
    d.expires_at,
    d.revoked_at
FROM delegations d
WHERE d.id = $1
