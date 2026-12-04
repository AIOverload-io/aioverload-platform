-- Upsert one Cedar policy (generated or manual).
INSERT INTO cedar_policies (id, policy_text, generated, updated_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (id) DO UPDATE SET
    policy_text = $2,
    generated = $3,
    enabled = true,
    updated_at = now()
