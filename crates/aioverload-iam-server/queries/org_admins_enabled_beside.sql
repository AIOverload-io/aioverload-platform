-- The enabled org-admins beside one principal — the last-admin lockout
-- guard: a disable or an org-admin role revocation that would leave this
-- count at zero is refused, or the organization could never administer
-- itself again (no bootstrap runs while an org-admin exists, enabled or
-- not).
SELECT count(*) AS enabled_beside
FROM principals p
JOIN principal_roles r ON r.principal_id = p.id
WHERE r.role = 'org-admin'
  AND p.id <> $1
  AND NOT p.disabled
