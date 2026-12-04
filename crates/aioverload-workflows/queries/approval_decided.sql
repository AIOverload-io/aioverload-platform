-- The already-recorded decision of an approval task, when decided.
SELECT decision, decided_by FROM approval_tasks
WHERE execution_id = $1 AND step_id = $2 AND status = 'decided'
