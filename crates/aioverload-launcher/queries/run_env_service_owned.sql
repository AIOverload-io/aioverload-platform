-- Whether the run's environment is owned by the launcher's service
-- principal — the teardown's leg choice.
SELECT service_owned_env
FROM runs
WHERE id = $1
