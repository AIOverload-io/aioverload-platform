-- Every implementation attempt of an item, oldest first — visible from
-- decide time, the PR fields null while in flight.
SELECT id, work_item_id, effect_id, execution_id, input, run_id, pr_provider, pr_url, pr_ref, base_sha, branch, created_at
FROM implementation_attempts WHERE work_item_id = $1 ORDER BY created_at, id
