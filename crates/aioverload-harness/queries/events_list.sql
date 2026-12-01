-- Replay one session's events in sequence order.
SELECT id, session_id, seq, kind, payload, at
FROM session_events
WHERE session_id = $1
ORDER BY seq ASC
