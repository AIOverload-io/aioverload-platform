-- Every project, oldest first. The storage read stays unscoped; the M3
-- list face SQL-scopes rows to the caller's own and member projects
-- (org-admin unfiltered) per ADR-0029 §4.
SELECT id, name, description, owner_id, status, created_at, updated_at FROM projects ORDER BY created_at, id
