-- The human the run is initiated for (the reporter the owning service
-- started the work for): the resolver exposes it as the resource's
-- `members` so the read actions (`launcher.agents.read`,
-- `launcher.agents.output`) admit them beside the owner. Nullable — runs
-- created before this column keep a NULL initiator and resolve an empty
-- member set, exactly the pre-column deny. Resolver-only: the column never
-- joins the public RunRecord. No FK: principals live in iam's database
-- (the owner_id precedent).
ALTER TABLE runs ADD COLUMN initiator_id uuid;
