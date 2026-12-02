-- The stop claims the run: only a non-terminal run can enter `stopping`,
-- and exactly one concurrent stop wins the transition — the conditional
-- update is the first-writer-wins decision, atomic across replicas.
UPDATE runs
SET status = 'stopping', updated_at = now()
WHERE id = $1 AND status IN ('launching', 'running')
RETURNING id
