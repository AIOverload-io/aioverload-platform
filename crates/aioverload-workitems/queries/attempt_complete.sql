-- Complete the attempt row the decide inserted, first-writer-wins: a
-- redelivery or an engine retry finds `run_id` already set, reads the
-- completed row and replays it — no duplicate attempt, no overwritten PR.
UPDATE implementation_attempts
SET run_id = $3, pr_provider = $4, pr_url = $5, pr_ref = $6, base_sha = $7, branch = $8
WHERE work_item_id = $1 AND effect_id = $2 AND run_id IS NULL
