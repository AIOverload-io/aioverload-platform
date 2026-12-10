-- The human an execution is initiated for (the reporter the owning service
-- started the work for): the resolver exposes it as the resource's `members`
-- so the read actions (`workflows.executions.get`) admit them beside the
-- owner. Nullable — executions started before this column keep a NULL
-- initiator and resolve an empty member set, exactly the pre-column deny.
-- No FK: principals live in iam's database (the owner_id precedent).
ALTER TABLE executions ADD COLUMN initiator_id uuid;
