-- Insert a proposal, deduplicated by (work_item_id, effect_id); the first
-- writer wins, a redelivery conflicts and is a no-op.
INSERT INTO proposals (id, work_item_id, effect_id, run_id, summary, body)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (work_item_id, effect_id) DO NOTHING
