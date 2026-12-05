-- Reclaim a reservation whose lease expired (the reserver crashed).
UPDATE command_journal SET reserved_at = now() WHERE command_id = $1
