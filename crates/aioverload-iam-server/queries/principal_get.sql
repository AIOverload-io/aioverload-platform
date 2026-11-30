-- One principal with fresh roles and scopes.
-- Agents carry the scopes of their active (unrevoked, unexpired) delegation;
-- humans and machines carry their granted scopes.
SELECT
    p.id,
    p.kind,
    p.name,
    p.disabled,
    COALESCE(ARRAY_AGG(DISTINCT pr.role) FILTER (WHERE pr.role IS NOT NULL), '{}') AS roles,
    CASE
        WHEN p.kind = 'agent' THEN COALESCE((
            SELECT d.scopes
            FROM delegations d
            WHERE d.agent_id = p.id
              AND d.revoked_at IS NULL
              AND d.expires_at > now()
            ORDER BY d.issued_at DESC
            LIMIT 1
        ), '{}')
        ELSE COALESCE(ARRAY_AGG(DISTINCT ps.scope) FILTER (WHERE ps.scope IS NOT NULL), '{}')
    END AS scopes
FROM principals p
LEFT JOIN principal_roles pr ON pr.principal_id = p.id
LEFT JOIN principal_scopes ps ON ps.principal_id = p.id
WHERE p.id = $1
GROUP BY p.id
