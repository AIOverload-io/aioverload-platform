-- Append one session event, assigning the next sequence number atomically
-- inside the insert: a concurrent append of the same next slot loses to
-- the UNIQUE (session_id, seq) constraint instead of double-numbering.
INSERT INTO session_events (id, session_id, seq, kind, payload, at)
VALUES ($1, $2, (SELECT COALESCE(MAX(seq), 0) + 1 FROM session_events WHERE session_id = $2), $3, $4, now())
RETURNING id, session_id, seq, kind, payload, at
