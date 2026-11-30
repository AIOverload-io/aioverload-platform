-- Persist one audit event; the durable trail fails closed with the guard.
INSERT INTO audit_events (id, occurred_at, kind, action, resource, principal_id, reason, source, context)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
