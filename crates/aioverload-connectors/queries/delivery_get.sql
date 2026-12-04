-- Read a delivery's ledger row.
SELECT status, execution_id, job_id FROM webhook_deliveries WHERE delivery_id = $1
