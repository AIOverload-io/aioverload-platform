-- Terminal runs whose environment destroy never confirmed — the boot
-- reconciler's sweep list: a destroy that failed at finalize/stop, or a
-- crash between the terminal transition and the destroy. Only the
-- launcher's own runs are listed, so an environment the launcher's runs
-- do not reference is never touched. Non-terminal runs are the close-out's
-- work, not the sweep's.
SELECT id, env_id
FROM runs
WHERE status IN ('succeeded', 'failed', 'stopped')
  AND env_id IS NOT NULL
  AND NOT env_destroyed
ORDER BY created_at
