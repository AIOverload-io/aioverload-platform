-- Read the attempt of one implementation execution (the reconciler's
-- re-drive reads the persisted canonical input verbatim).
SELECT id, work_item_id, effect_id, execution_id, input, run_id, pr_provider, pr_url, pr_ref, base_sha, branch, created_at
FROM implementation_attempts WHERE work_item_id = $1 AND execution_id = $2
