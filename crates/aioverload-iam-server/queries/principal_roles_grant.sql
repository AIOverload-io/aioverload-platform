-- Grant roles to a principal; unknown roles fail the foreign key.
INSERT INTO principal_roles (principal_id, role)
SELECT $1::uuid, r
FROM unnest($2::text[]) AS r
ON CONFLICT DO NOTHING
