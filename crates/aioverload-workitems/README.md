# aioverload-workitems

The agent-native work-item service (ADR-0025), extended into the Software
Factory's Story-to-PR loop (ADR-0026): the provider-neutral WorkItem domain —
the type catalog, the Epic→Story hierarchy, the status machines, the
delegation-validated assignment, agent proposals, implementation attempts and
the append-only activity history — with dual guarded HTTP/NATS faces over one
ops layer. workflows owns Jobs and execution state; workitems stores only
foreign UUIDs. No vendor fields, no `WorkItemProvider` trait: a future Jira
integration arrives through aioverload-connectors with the same contract.

## The Story machine (ADR-0026 §1)

```text
ready → in_progress → in_review → implementing → pr_review → done
  ↑__________│____________│_____________│             │
  │          │            │             └─────────────┘ (decide reject at
  │          │            │                              pr_review: a new
  └──────────┴────────────┴── cancelled, from any         implementation
                              non-terminal state          attempt)
```

- `assign` validates the delegation through iam introspection (active,
  `agent == assignee`, `delegator == reporter` — fail closed, audited) and
  starts the `story-refinement` workflow: one Job per assignment,
  deterministic UUIDv5 ids, the workflows journal deduplicating replays.
- The terminal `record-proposal` action effect lands the agent's analysis
  and moves the Story to `in_review` (service-internal).
- `decide` is **human-only** (ADR-0025 §7): at `in_review`, approve starts
  the implementation — it validates `target_repo`, commits the item
  transaction (status, `implementation_seq + 1`, derived ids, the attempt
  row carrying the canonical start input) first, then publishes the
  `story-implementation` start — and reject returns to `ready`. At
  `pr_review`, approve marks the Story `done` (the human's attestation the
  PR was merged) and reject — with the required review comment, 422
  otherwise — starts a new implementation attempt carrying the feedback.
- The terminal `record-implementation` action effect completes the attempt
  row first-writer-wins and moves the Story to `pr_review`
  (service-internal).
- The **reconciler** sweeps `in_progress`, `implementing` and `cancelled`
  items through the authoritative `GET /v0/executions/{id}` tri-state read:
  a missing start is re-driven with the recorded ids, the same envelope and
  the attempt row's persisted input (only ever on a NotFound read — a fresh
  insert, never a bypass of an existing execution's input-hash check); a
  terminal execution maps back to `ready`/`in_review` with an error
  activity row; a cancelled Story is never resurrected.
- **Cancellation** (ADR-0026 §7): `transition → cancelled` commits the
  status, then drives `workflows.v0.execution.<id>.cmd.cancel` inline —
  the deterministic `v5(execution_id, cancel)` envelope for first attempts
  and transport retries, a fresh v7 envelope after an executed-but-Err'd
  cancel (journaled Final) — until the authoritative read is terminal. The
  chain's settlement is persisted (`cancel_settled_at`, atomic
  first-writer-wins, one `cancel_settled` activity): settled items leave
  the sweep for good. The first Err of a chain writes the one
  `cancel_failed` activity (`cancel_failed_at`, same atomic discipline);
  later Errs only trace, the retries keep driving with fresh envelopes.

## Faces (ADR-0013)

- **HTTP** (`src/http.rs`): `POST /v0/items`, `GET /v0/items/{id}`,
  `edit`, `reparent`, `assign`, `decide`, `transition` — every route
  guarded deny-by-default, its action/resource contract committed in
  `contracts/openapi.json`.
- **NATS** (`src/commands.rs`): the same operations as durable commands on
  `workitems.v0.item.<id>.cmd.>`, replies on
  `workitems.v0.item.<id>.evt.reply`, contracts committed in
  `contracts/commands.json`.
- **Action consumer** (`src/action.rs`): the terminal steps of both
  workflows on `workflows.v0.action.workitems.<seid>.cmd.invoke`, resource
  kind `WorkItemEffect`, `who` = any verified publisher (confinement by the
  per-service NATS ACL); the handler dispatches on
  `command.action.operation` before parsing params.

Both item faces share one operation layer (`src/ops.rs`), one Cedar
baseline (generated from the same contracts), fresh owner resolution
(ADR-0012) and one audit trail.

## Storage (SQL-first)

Migration `0001` (never edited): the type catalog, `work_items`,
`proposals`, `activity`, `command_journal`. Migration `0002` (ADR-0026 §1):
`target_repo` (a provider-neutral catalog key — never a URL, never
credentials), the implementation Job coordinates, and
`implementation_attempts` — one row per attempt, inserted at decide time
with the canonical serialized start input, completed first-writer-wins by
the record-implementation effect. Migration `0003` (ADR-0026 §7): the
cancel chain's settlement markers — `cancel_settled_at` and
`cancel_failed_at`, the atomic first-writer-wins columns that settle a
cancelled Story for good and bound the cancel activities to one row.
Queries live in `queries/*.sql`, compile-time checked by sqlx, the
offline cache committed under `.sqlx/`.

## The committed workflow definitions

`contracts/workflows/story-refinement.json` (one `agent` analysis step,
one `record-proposal` action step) and
`contracts/workflows/story-implementation.json` (ADR-0026 §2: `snapshot` →
`implement` (workspace-seeded agent run) → `publish` →
`record-implementation`, `deadline_secs: 5400`). An operator publishes them
through workflows' guarded face; the crate config binds them as
`[story_workflow]` and `[implementation_workflow]`.

## Tests

Unit tests everywhere; the acceptance suite (`tests/acceptance.rs`) runs
the real in-workspace stack — Postgres, NATS, iam, workflows, launcher,
sandbox, harness — with only the model endpoint simulated, and proves the
hierarchy invariants, the status machines, the delegation validation, the
assignment/implementation idempotence, the human-only decision on both
faces, the reconciler's crash-heal and terminal mappings, the cancel
chain, and zero container residue on every path (panic included).

The factory suite (`tests/factory.rs`, ADR-0026 §9 F1–F13) extends the
stack with the REAL github-connector binary, the simulated GitHub (shared
from the connectors' test support) and a real SeaweedFS container as the
hand-off object store, and proves the whole Story → PR loop: the happy
path with the `succeeded` ⇒ change-set ordering, the review-feedback
retry, the envelope replays, the cancel chain (including the
executed-but-Err'd cancel re-driven with a fresh envelope), the
collect/publish validation boundaries, the snapshot integrity, the secret
hygiene and the panic-safe zero residue. The live GitHub App smoke runbook
(never executed) lives in the connectors crate's README.
