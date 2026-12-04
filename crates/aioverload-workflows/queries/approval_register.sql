-- Register a pending approval task; idempotent on (execution_id, step_id).
INSERT INTO approval_tasks (execution_id, step_id, approver_id)
VALUES ($1, $2, $3)
ON CONFLICT (execution_id, step_id) DO NOTHING
