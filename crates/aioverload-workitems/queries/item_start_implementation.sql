-- Start one implementation attempt (the decide commit of ADR-0026 §1): the
-- `implementing` status, the incremented seq and the derived Job/execution
-- ids — atomic first-writer-wins on the expected current status.
UPDATE work_items
SET status = 'implementing', implementation_seq = $2,
    implementation_job_id = $3, implementation_execution_id = $4, updated_at = now()
WHERE id = $1 AND status = $5
