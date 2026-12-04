-- Attach the correlated reply subject to a reserved command (the handler knows it).
UPDATE command_journal SET reply_subject = $2 WHERE command_id = $1
