-- Record the decision on a pending approval task, atomically binding the
-- verified decider to the step's assigned approver; no row when none is
-- pending for THIS decider.
UPDATE approval_tasks
SET status = 'decided', decision = $3, decided_by = $4, decided_at = now(), comment = $5
WHERE execution_id = $1 AND step_id = $2 AND status = 'pending' AND approver_id = $4
RETURNING decision, decided_by
