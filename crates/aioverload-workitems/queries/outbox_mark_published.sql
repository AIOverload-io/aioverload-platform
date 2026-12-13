-- Mark one claimed row published only after JetStream's PublishAck, and only
-- while this batch's claim_id still owns it.
UPDATE workitems_outbox
SET published_at = now(),
    lease_until = NULL
WHERE id = $1
  AND claim_id = $2
  AND published_at IS NULL
RETURNING id
