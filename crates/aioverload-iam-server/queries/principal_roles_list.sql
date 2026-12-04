-- The roles of one principal.
SELECT role FROM principal_roles
WHERE principal_id = $1
ORDER BY role
