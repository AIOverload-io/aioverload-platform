-- Persist one audit event; the durable trail fails closed with the guard.
-- Idempotent on the event id: this service persists its own events before
-- publishing them, so a subscriber echo of the same event (or an at-least-once
-- redelivery) must not error — it is already on the trail. Real store errors
-- still fail: the ON CONFLICT arm swallows only duplicate ids.
INSERT INTO audit_events (id, occurred_at, kind, action, resource, principal_id, reason, source, context)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO NOTHING
