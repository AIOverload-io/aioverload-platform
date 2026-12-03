-- One run enters the store at the start of its pipeline, in `launching`.
-- `service_owned_env` records who owns the environment the pipeline is
-- about to create (the launcher's service principal for a service-driven
-- launch, the caller otherwise) — the teardown's leg choice.
INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status, service_owned_env)
VALUES ($1, $2, $3, $4, $5, 'launching', $6)
