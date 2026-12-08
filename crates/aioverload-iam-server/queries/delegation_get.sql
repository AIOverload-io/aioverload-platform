-- One delegation with its delegator's kind, for the guard's chain check.
-- The scopes are the EFFECTIVE scopes (F3): the delegation's grants narrowed
-- to the delegator's CURRENT scopes — when a delegator loses a scope, every
-- delegation they minted stops granting it at the next read. The delegator's
-- current scopes are the granted principal_scopes rows: a v0 delegator is a
-- human or a machine, never an agent (ADR-0030 — a delegation has exactly
-- one level), so a legacy row whose delegator is an agent narrows to the
-- EMPTY scope set, fail closed, never to the agent's raw delegation scopes.
-- Fail closed: the join is inner, so a delegation whose delegator is gone
-- answers no row (the guard denies), and any read failure is an error the
-- guard fails closed on.
SELECT
    d.id,
    d.agent_id,
    d.delegator_id,
    dp.kind AS delegator_kind,
    ARRAY(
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
    ) AS scopes,
    d.expires_at,
    d.revoked_at
FROM delegations d
JOIN principals dp ON dp.id = d.delegator_id
WHERE d.id = $1
