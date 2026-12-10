-- Start one implementation attempt (the decide commit of ADR-0026 §1): the
-- `implementing` status, the incremented seq and the derived Job/execution
-- ids — atomic first-writer-wins on the expected current status. The
-- implementation initiator is persisted in the same write (ADR-0035 §5):
-- the authenticated human decider for an imported item, the reporter for a
-- human-reported one — every reconciler re-drive replays it verbatim.
UPDATE work_items
SET status = 'implementing', implementation_seq = $2,
    implementation_job_id = $3, implementation_execution_id = $4,
    implementation_initiator_id = $6, updated_at = now()
WHERE id = $1 AND status = $5
