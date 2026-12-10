-- Mark a delivery's terminal ledger status (started, ignored, failed or
-- accepted).
UPDATE webhook_deliveries
SET status = $2, execution_id = $3, job_id = $4, error = $5, updated_at = now()
WHERE delivery_id = $1
