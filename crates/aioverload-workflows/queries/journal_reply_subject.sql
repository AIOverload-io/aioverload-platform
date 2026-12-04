-- The recorded reply subject of a command, for replay republication.
SELECT reply_subject FROM command_journal WHERE command_id = $1
