-- The stopping state and the environment-destroy marker.
--
-- `stopping` is the non-terminal state a stop enters before the terminal
-- `stopped`: the launcher asks the harness to stop the session's turn,
-- gives it a bounded grace, then destroys the environment. The run stays
-- resumable (the boot reconciler closes a stop a crashed launcher left
-- mid-way) and the monitor's wind-down events still record — only the
-- terminal transition is reserved for the stop that claimed the run.
--
-- `env_destroyed` confirms the environment destroy: the reconciler's sweep
-- retries only unconfirmed environments, so a confirmed one is never
-- destroyed twice and a failed destroy never leaks. Existing terminal rows
-- default to unconfirmed: the first boot's sweep re-asks the sandbox (a
-- 404 confirms and marks) — one noisy boot, then exact.
ALTER TABLE runs DROP CONSTRAINT runs_status_check;
ALTER TABLE runs ADD CONSTRAINT runs_status_check
    CHECK (status IN ('launching', 'running', 'stopping', 'succeeded', 'failed', 'stopped'));
ALTER TABLE runs ADD COLUMN env_destroyed boolean NOT NULL DEFAULT false;
