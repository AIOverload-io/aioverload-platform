-- Read one attempt by its dedup key (the record-implementation
-- step-execution id).
SELECT id, work_item_id, effect_id, execution_id, input, run_id, pr_provider, pr_url, pr_ref, base_sha, branch, created_at
FROM implementation_attempts WHERE work_item_id = $1 AND effect_id = $2
