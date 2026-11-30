-- Revoke roles from a principal.
DELETE FROM principal_roles
WHERE principal_id = $1
  AND role = ANY($2::text[])
