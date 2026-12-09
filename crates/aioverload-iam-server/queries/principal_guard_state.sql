-- The fresh state of a last-admin-guard target inside the critical section:
-- the disabled flag and whether it holds the org-admin role — the two bits
-- the lockout guard decides on, for a disable and for an org-admin role
-- revocation alike, read under the advisory lock so no concurrent cut can
-- change them mid-decision. No row: the principal is unknown (the caller
-- answers 404; the section rolls back, the lock releases with the
-- transaction).
SELECT
    p.disabled,
    EXISTS (
        SELECT 1
        FROM principal_roles r
        WHERE r.principal_id = p.id
          AND r.role = 'org-admin'
    ) AS org_admin
FROM principals p
WHERE p.id = $1
