-- Every principal assigned to an approval task on the execution, pending or
-- decided — the coarse owner set the Cedar decision checks: each assigned
-- approver passes (including an idempotent replay of their own decision),
-- and the exact step + pending status is enforced atomically by
-- approval_decide.sql.
SELECT approver_id FROM approval_tasks WHERE execution_id = $1
