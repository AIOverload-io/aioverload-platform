-- The NATS subjects a set of scopes grants, by direction.
SELECT direction, subject
FROM scope_subjects
WHERE scope = ANY($1::text[])
ORDER BY direction, subject
