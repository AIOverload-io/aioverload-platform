-- The guard resolver's read: the run's owner and initiator (the members
-- arm), nothing else — the public record never carries the initiator.
SELECT owner_id, initiator_id
FROM runs
WHERE id = $1
