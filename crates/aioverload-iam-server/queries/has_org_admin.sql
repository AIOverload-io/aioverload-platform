-- Whether any principal holds the org-admin role yet.
SELECT EXISTS (
    SELECT 1 FROM principal_roles WHERE role = 'org-admin'
) AS has_admin
