-- Grant scopes to a principal; unknown scopes fail the foreign key.
INSERT INTO principal_scopes (principal_id, scope)
SELECT $1::uuid, s
FROM unnest($2::text[]) AS s
ON CONFLICT DO NOTHING
