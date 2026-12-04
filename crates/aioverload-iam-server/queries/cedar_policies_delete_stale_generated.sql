-- Drop generated policies that no longer have a contract behind them;
-- manual policies are never touched by the generator.
DELETE FROM cedar_policies
WHERE generated
  AND NOT (id = ANY($1::text[]))
