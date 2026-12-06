-- Insert the attempt row at decide time, carrying the canonical serialized
-- start input — the exact value the start command carries, re-read verbatim
-- by the reconciler's re-drive (never a reconstruction).
INSERT INTO implementation_attempts (id, work_item_id, effect_id, execution_id, input)
VALUES ($1, $2, $3, $4, $5)
