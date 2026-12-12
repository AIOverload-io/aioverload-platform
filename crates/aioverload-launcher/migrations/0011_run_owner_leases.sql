-- Per-run owner leases and fencing (ADR-0039 §4, M3):
-- every non-terminal run is bound to one stable replica id, a monotonically
-- increasing fencing epoch and a database-clock lease deadline. Only the
-- current (owner_replica_id, fencing_epoch) may finalize, stop, append or
-- confirm a destroy; an expired lease can be adopted with fencing_epoch + 1,
-- which fences out any stale writer. Pre-0011 rows keep NULL owner/lease and
-- epoch 0, so they are immediately adoptable by the first active reconciler.
ALTER TABLE runs
    ADD COLUMN owner_replica_id text,
    ADD COLUMN fencing_epoch bigint NOT NULL DEFAULT 0,
    ADD COLUMN lease_until timestamptz;

-- Exclusive per-replica identity lease: a restarted replica retains its id,
-- while a second live process configured with the same id cannot claim it
-- until the first stops heartbeating (crash) or releases it (clean drain).
CREATE TABLE launcher_replicas (
    replica_id text PRIMARY KEY,
    boot_id uuid NOT NULL,
    lease_until timestamptz NOT NULL,
    fencing_epoch bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX runs_lease_until_idx ON runs (lease_until)
    WHERE status IN ('launching', 'running', 'stopping');
