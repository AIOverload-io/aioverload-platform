-- One principal by name, with its password hash, roles and scopes.
-- The token exchange's username/password door.
SELECT
    p.id,
    p.kind,
    p.name,
    p.disabled,
    p.password_hash,
    COALESCE(ARRAY_AGG(DISTINCT pr.role) FILTER (WHERE pr.role IS NOT NULL), '{}') AS roles,
    COALESCE(ARRAY_AGG(DISTINCT ps.scope) FILTER (WHERE ps.scope IS NOT NULL), '{}') AS scopes
FROM principals p
LEFT JOIN principal_roles pr ON pr.principal_id = p.id
LEFT JOIN principal_scopes ps ON ps.principal_id = p.id
WHERE p.name = $1
GROUP BY p.id
