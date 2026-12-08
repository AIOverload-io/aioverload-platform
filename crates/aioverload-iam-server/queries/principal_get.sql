-- One principal with fresh roles and scopes.
-- Agents carry the scopes of their active (unrevoked, unexpired) delegation;
-- humans and machines carry their granted scopes.
--
-- An agent's scopes are that delegation's EFFECTIVE scopes (F3): the
-- delegation's grants narrowed to the delegator's CURRENT scopes — so the
-- plain exchange, the guard's fresh record and the NATS credential mint all
-- stop granting a scope the moment the delegator loses it. The delegator's
-- current scopes are the granted principal_scopes rows: a v0 delegator is a
-- human or a machine, never an agent (ADR-0030 — a delegation has exactly
-- one level), so a legacy row whose delegator is an agent narrows the agent
-- to the EMPTY scope set, fail closed, never to the agent delegator's raw
-- delegation scopes. Fail closed: the delegation read joins its delegator,
-- so a delegation whose delegator is gone is not active, and a delegator
-- holding none of the granted scopes narrows the agent to the empty set.
SELECT
    p.id,
    p.kind,
    p.name,
    p.disabled,
    COALESCE(ARRAY_AGG(DISTINCT pr.role) FILTER (WHERE pr.role IS NOT NULL), '{}') AS roles,
    CASE
        WHEN p.kind = 'agent' THEN COALESCE((
            SELECT ARRAY(
                SELECT s
                FROM unnest(d.scopes) AS s
                WHERE s = ANY(
                    CASE
                        WHEN dp.kind = 'agent' THEN '{}'
                        ELSE COALESCE((
                            SELECT array_agg(ps.scope)
                            FROM principal_scopes ps
                            WHERE ps.principal_id = dp.id
                        ), '{}')
                    END
                )
            )
            FROM delegations d
            JOIN principals dp ON dp.id = d.delegator_id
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
