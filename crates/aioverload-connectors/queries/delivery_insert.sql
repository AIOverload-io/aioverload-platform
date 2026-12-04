-- Record a verified delivery as pending; the first writer wins, a
-- redelivery reads the existing row.
INSERT INTO webhook_deliveries (delivery_id, event, action, installation_id, repository_id, repository, status)
VALUES ($1, $2, $3, $4, $5, $6, 'pending')
ON CONFLICT (delivery_id) DO NOTHING
