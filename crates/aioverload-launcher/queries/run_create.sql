-- One run enters the store at the start of its pipeline, in `launching`,
-- bound to the creating replica's id, fencing epoch 1 and lease deadline.
-- `service_owned_env` records who owns the environment the pipeline is
-- about to create (the launcher's service principal for a service-driven
-- launch, the caller otherwise) — the teardown's leg choice. The workflow
-- coordinates (ADR-0017) are all set or all NULL. `initiator_id` is the
-- human the run is initiated for — resolver-only, never in the public DTO.
INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status, service_owned_env,
                  job_id, workflow_execution_id, step_execution_id, initiator_id,
                  owner_replica_id, fencing_epoch, lease_until)
VALUES ($1, $2, $3, $4, $5, 'launching', $6, $7, $8, $9, $10,
        $11, 1, now() + $12 * interval '1 millisecond')
RETURNING fencing_epoch
