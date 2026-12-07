-- Register a project's repository reference (ADR-0029 §3); the composite
-- primary key makes the registration idempotent — the first writer wins,
-- a replayed registration conflicts and is a no-op whose read returns the
-- existing row.
INSERT INTO project_repositories (project_id, key, provider, external_ref, url, added_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (project_id, key) DO NOTHING
