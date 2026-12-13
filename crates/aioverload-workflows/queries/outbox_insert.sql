-- Enqueue one non-secret event in the domain's own outbox (idempotent on event id).
INSERT INTO workflows_outbox (id, subject, envelope, created_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (id) DO NOTHING
