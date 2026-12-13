# aioverload-workitems

The agent-native work-item service (ADR-0025), extended into the Software
Factory's Story-to-PR loop (ADR-0026) and its Project-governed form
(ADR-0029): the provider-neutral WorkItem domain — the type catalog, the
Epic→Story hierarchy, the status machines, the delegation-validated
assignment, agent proposals, implementation attempts and the append-only
activity history — plus the Project aggregate: projects, membership and
repository references, the one governable identity that aggregates people,
repositories and work. Dual guarded HTTP/NATS faces over one ops layer.
workflows owns Jobs and execution state; workitems stores only foreign
UUIDs (project owners and members are iam principals, no cross-service
FK). No vendor fields, no `WorkItemProvider` trait: a future Jira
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
  `agent == assignee`, `delegator == reporter` OR the caller themselves —
  a project member assigns with their own delegation — fail closed,
  audited) and starts the `story-refinement` workflow: one Job per
  assignment, deterministic UUIDv5 ids, the workflows journal
  deduplicating replays.
- The terminal `record-proposal` action effect lands the agent's analysis
  and moves the Story to `in_review` (service-internal).
- `decide` is **human-only** (ADR-0025 §7): at `in_review`, approve starts
  the implementation — it validates `target_repo` (against the project's
  registered keys, ADR-0029 §5), commits the item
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

## Projects (ADR-0029)

The Project is the aggregate root of the work-organization domain:
`projects` (an owner, `active`/`archived` — names are display only, the
id is the identity), `project_members` (any principal kind — belonging,
never authority: membership never substitutes for a delegation) and
`project_repositories` (the business axis: which repositories belong to
which project, keyed by the opaque catalog key — the SINGLE join point
with the connector's provider catalog; the connector stays the provider
axis and never learns projects). Registration shape-validates the key
but never validates it against the connector: a registered key with no
connector entry is honest drift, unusable until configured, failing
closed at effect time. **Deletion does not exist**: archive is the
terminal, reversible move (`restore`), and no delete route or command
verb is declared on either face — the guards deny them undeclared.

Authorization — Core evaluates, Factory owns the rows, the ADR-0012
service-side resolver carries the facts into the decision: the Project
kind carries the `owner` and `members` attribute arms. `get`/`items`
admit owner ∨ member ∨ org-admin; `edit`, `archive`, `restore`, the
member and the repository operations are owner ∨ org-admin (the
`owner_id` transfer is org-admin only); the list face is signed-in with
SQL-scoped rows (own ∨ member, the org-admin unfiltered); the create is
human-only — agents never self-organize. Six lifecycle
events (`workitems.v0.project.created`, `status_changed`,
`project_member.added`/`removed`, `project_repository.registered`/
`removed`, `correlation_id` = the project id) commit to
`workitems_outbox` in the same Postgres transaction as the real
effect — never on replays — and are relayed at-least-once to
JetStream (`WORKITEMS_EVENTS`), never authoritative.

The WorkItem kind carries the same two arms since the members amendment
(R0): a filed item resolves `owner` = its reporter and `members` = the
filing project's members (a legacy unfiled item resolves an empty member
set, so the arm can only deny there). `get`, `assign`, `decide` and
`transition` admit reporter ∨ member ∨ org-admin; `edit`/`reparent` stay
reporter ∨ org-admin — members operate filed items, they do not reshape
them. Two ops-layer narrowings ride beside the Cedar arms, audited on
both faces: a member may only `transition → cancelled` (every other
manual target is the reporter's or the org-admin's), and the assignment's
delegation must be the reporter's or the caller's own. The decide's
human-only rule is unchanged — a member decides in person, a delegated
agent never does. On the NATS face proofs carry no roles, so the
org-admin arm stays inert there (declared for vocabulary parity): an
org-admin who is neither reporter nor member is denied on that face,
exactly like any outsider.

The WorkItem integration (ADR-0029 §5): `create` requires a
`project_id` (absent, unknown or archived project → 400, the house
realization of the ADR's 422 language) and the caller must be the
project's owner, a member or an org-admin — the `project_member_allowed`
audited ops predicate beside the unchanged Cedar signed-in contract (the
B1 precedent: a to-be-created item has no resolvable id, so no attribute
arm could fire). `edit` files a legacy unfiled item exactly once;
cross-project moves are a v1 non-goal, and the Epic→Story hierarchy
stays inside one project. `decide` re-checks `target_repo` against the
project's registered keys before starting the implementation (the
connector axis still refuses unconfigured keys at effect time).
Archived projects refuse item creation, assignment and the decide's
Job-starting paths (400; on assignment and the decide's Job-starting
paths the reason also lands in an activity row — a refused creation has
no item to attach one to, so its reason rides the 400 body); reads, edits,
the verdict-only decides, manual transitions and cancellation stay
open; in-flight executions are never auto-cancelled; the reconciler
keeps healing. Legacy items created before the project concept stay
unfiled and keep today's exact behavior until an operator files them —
a transitional state (§11), visible as a null `project_id`.

Two honest limits, pinned as behaviors: an owner who loses their Core
identity (a disabled principal) cannot act at all — iam refuses their
authentication, and a still-signed token fails closed at the fresh
principal read — while the org-admin administrates the whole project
surface and can transfer the ownership away; no cleanup cascade exists.
And membership removal revokes nothing: an in-flight execution of the
removed member runs to terminal, and their still-valid delegation keeps
answering for re-assignment of their items until Core revokes or
expires it — assignment is delegation-gated (`delegator == reporter` or
the caller, through iam introspection); the guard's members arm admits
the member to the route, the delegation check is what arms the agent.

## The external work-item import (ADR-0035 R1)

One NATS-only guarded command, `workitems.v0.item.<id>.cmd.import_external`
(payload `ExternalWorkItemUpsert`, contracts committed in
`contracts/commands.json`), upserts one external issue as a `ready` Story —
the one-way, provider-neutral intake of ADR-0033 §4–§6:

- **Machine-only, reporter = the proof subject.** The Cedar contract is
  signed-in; the machine-only rule is an audited ops predicate (a Cedar
  role arm could not fire on the messaging face — proofs carry no roles),
  so a human, an agent or a delegated caller is denied and audited even if
  a transport ACL erred. The reporter is the authenticated machine
  principal, never a payload field.
- **Deterministic identity.** The item id is UUIDv5 over
  `<provider>/<repository_key>/<external_id>`
  (`ids::external_item_id` — the R2 connector mirrors the pinned vector);
  the command recomputes it and refuses a subject id that does not match.
  GitHub and GitLab can both have a `#42` without collision; the internal
  UUID stays authoritative.
- **One deterministic import Epic per triple.** Stories file under the
  machine-owned, root Epic `External issues (<provider>:<key>)` whose id
  derives from `<project_id>/<provider>/<repository_key>`
  (`ids::import_epic_id`) — created lazily, no extra table. The project
  resolves from the registered `repository_key` joined to the project
  state: zero registrations, an ambiguous one (even with an archived
  twin) or an archived project each fail deterministically and journaled;
  the import never auto-registers and never files elsewhere.
- **Atomic, idempotent, freshness-guarded.** The Epic ensure, the
  Story+reference insert and the activity land transactionally; a
  duplicate or raced delivery converges on the same rows (the primary
  keys are the gate). The stored `external_updated_at` is the ordering
  authority of an atomic guard (`UPDATE … WHERE external_updated_at <
  $new`): an equal or older delivery is acknowledged, never applied. A
  fresher delivery moves ONLY the imported fields (title, description,
  labels, url) and appends the machine's external activity
  (`external_imported`/`external_edited`/`external_closed`/
  `external_reopened`) — an external close never deletes or cancels, an
  external edit never resets the internal state (status, assignee,
  delegation, project, target_repo, attempt counters), a reopen records
  its activity only. A missed `opened` is self-healing: the first
  delivery of any kind upserts. `item.created` fires on the actual create
  alone — never on a replay or an update.
- **The imported item's human chain (ADR-0035 §5).** The refinement
  initiator is the authenticated human assigner, the implementation
  initiator the authenticated human decider — derived server-side from
  the verified actor on both faces, persisted on the item
  (`analysis_initiator_id` / `implementation_initiator_id`), and replayed
  verbatim by every reconciler re-drive. Since ADR-0036 §5 (migration
  0006) an execution id with a NULL initiator is unrepresentable — the
  CHECK constraints reject it and the reconciler warns and skips such a
  row rather than fabricating an initiator. A human-reported item keeps
  the reporter as initiator, including an org-admin assignment — exactly
  as before.

The reference rides the reads: `WorkItem.external_ref` is populated on the
item detail and the project items list (both faces) and `null` on a
platform-native item. Labels are data only — stored and displayed, never
routed on. No HTTP import route exists, and no Portal work rides this
round.

## Faces (ADR-0013)

- **HTTP** (`src/http.rs`): the item routes `POST /v0/items`,
  `GET /v0/items/{id}`, `edit`, `reparent`, `assign`, `decide`,
  `transition`, and the project routes `POST /v0/projects` (with
  `GET /v0/projects` as the SQL-scoped list), `GET /v0/projects/{id}`,
  `GET /v0/projects/{id}/items`, `edit`, `archive`, `restore`,
  `members`, `members/remove`, `repositories`, `repositories/remove` —
  every route guarded deny-by-default, its action/resource contract
  committed in `contracts/openapi.json`.
- **NATS** (`src/commands.rs`): the same operations as durable commands —
  the item arm on `workitems.v0.item.<id>.cmd.>`, the project arm on
  `workitems.v0.project.<id>.cmd.>` (`create`, `get`, `edit`, `archive`,
  `restore`, `add_member`, `remove_member`, `add_repository`,
  `remove_repository`), plus the NATS-only `import_external` (ADR-0035
  §3), replies on `workitems.v0.<kind>.<id>.evt.reply`,
  contracts committed in `contracts/commands.json`.
- **Action consumer** (`src/action.rs`): the terminal steps of both
  workflows on `workflows.v0.action.workitems.<seid>.cmd.invoke`, resource
  kind `WorkItemEffect`, `who` = any verified publisher (confinement by the
  per-service NATS ACL); the handler dispatches on
  `command.action.operation` before parsing params.

Both kinds' faces share one operation layer (`src/ops.rs`), one Cedar
baseline (generated from the same contracts), fresh owner and member
resolution (ADR-0012) and one audit trail.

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
Migration `0004` (ADR-0029 §2): `projects`, `project_members`,
`project_repositories` and the nullable `work_items.project_id` (the §11
transition — existing rows stay unfiled until an operator files them),
plus the membership and filing indexes. Migration `0005` (ADR-0035 R1):
`work_item_external_refs` — the 1:1 external reference of an imported
item, UNIQUE `(provider, repository_key, external_id)` — and the nullable
`work_items.analysis_initiator_id` / `implementation_initiator_id` (the
imported item's persisted human chain).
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

The project suites: `tests/projects.rs` (the storage layer — the
project/membership/reference queries and the kind-dispatched attribute
resolver, real Postgres only), `tests/projects_face.rs` (the M3 dual
faces — parity, journal replay, the live members arm, the first-writer
wins edit, the org-admin-only transfer, the SQL-scoped list, the six
lifecycle events, the stream extension at boot), `tests/project_items.rs`
(the M4 WorkItem integration — the membership-gated create, the
one-project hierarchy, the one-time legacy filing, the decide's repository
re-check, the archived refusals with reads open, the unfiled transition)
and `tests/project_scenarios.rs` (the M5 close-out of ADR-0029 §10 — the
nine-scenario map in its header, with the disabled-owner and the
member-removed-mid-execution behaviors and the deletion-does-not-exist
posture pinned on the real stack).

The import suite (`tests/import_external.rs`, ADR-0035 R1) drives the
NATS-only `import_external` command on the real stack: the create under
the deterministic Epic, the same-envelope replay and the equal/stale
no-ops, the freshness-guarded edit that never resets the internal state,
the close/reopen activity-only discipline, the self-healing missed-open,
the unknown/ambiguous/archived key refusals (journaled), the human and
delegated-agent denials (audited), the subject-id mismatch refusal, the
two-providers `#42` pair, the create race converging on one Epic and one
Story, the persisted human initiators carried into the real workflows
executions and replayed verbatim by the reconciler's re-drives, and the
external reference on the detail and list reads.

The factory suite (`tests/factory.rs`, ADR-0026 §9 F1–F13) extends the
stack with the REAL github-connector module composed in process, the simulated GitHub (shared
from the connectors' test support) and a real SeaweedFS container as the
hand-off object store, and proves the whole Story → PR loop: the happy
path with the `succeeded` ⇒ change-set ordering, the review-feedback
retry, the envelope replays, the cancel chain (including the
executed-but-Err'd cancel re-driven with a fresh envelope), the
collect/publish validation boundaries, the snapshot integrity, the secret
hygiene and the panic-safe zero residue. One Postgres and one SeaweedFS
are booted per test-binary process behind a suite lease (torn down when
the last test releases it); every test keeps its own seven databases, its
own bucket and its own NATS container, so parallel tests stay isolated.
The live GitHub App smoke runbook
(never executed) lives in the connectors crate's README.
