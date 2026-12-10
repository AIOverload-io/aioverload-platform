# AiOverload platform — repository rules

Rules for every crate and every agent working in this monorepo. The org
memory (`aioverload-org`, private and separate) holds the program board,
ADRs and reports; read `state.md` and the relevant ADRs before any task.

`aioverload-platform` is the canonical source for every AiOverload crate
(ADR-0024). The eight legacy per-crate repositories are archived on
GitHub — consultable read-only history (tags, releases, PRs) — never
deleted, never rewritten. Nothing new is committed there.

## Language

- Code, code comments, commit messages, docs, READMEs, issues and PR
  descriptions: English.
- Chat replies to the human: French.

## Layout — one concern per crate

- `crates/aioverload-<name>/` — one crate per former repo, unchanged inside
  (src, tests, migrations, contracts, queries, catalogs). Crate boundaries
  are the old repo boundaries; no crate merges, no new abstraction layers.
- `tools/xtask/` — the std-only task runner (`cargo xtask ...`); repo
  automation lives here, never published, excluded from releases.
- Root: one `[workspace]` Cargo.toml, one Cargo.lock, one
  rust-toolchain.toml (MSRV 1.97.1, deliberate pin), one release-plz.toml,
  one CI workflow plus the release-plz workflow (`.github/workflows/`).

## Dependencies

- **Internal**: workspace path dependencies only
  (`aioverload-x = { version = "…", path = "../aioverload-x" }`). Never add
  a git dependency on a sibling — a crate resolving the same sibling as
  both git and path is a build-breaking duplicate.
- **External**: crates.io, Apache-2.0 or MIT only (out: AGPL, MinIO,
  Garage). Versions are declared per crate today and migrate to the root
  `[workspace.dependencies]` table over time; that table is authoritative —
  no silent external upgrades: the unified lock is diffed against it, and
  needed pins are precise and commented (see the bollard 0.20 entry).
- **Every crate builds on `aioverload-shared`** (CLI, layered config,
  logging, OTLP observability; `http`/`objects` features as needed). Common
  logging/telemetry init happens once per binary via shared — no per-crate
  re-plumbing.

## CI (one workflow, `.github/workflows/ci.yml`)

- PRs run the **affected set**: `cargo xtask affected --base <ref>` maps
  the diff through the cargo-metadata DAG plus the committed non-Cargo
  edges (`tools/xtask/non-cargo-edges.txt`); root/unknown changes and any
  mapping failure fail toward running everything. A crate whose changed
  files are all isolated test files (`tests/`, `tests-js/`) expands only
  through dev and non-Cargo edges — its production dependents rerun on
  any non-test change.
- Pushes to `main` run the **full workspace** — `main` stays the truth.
- Per-crate extras live in `tools/ci-extras.json` (feature configurations,
  test args like workflows' `--test-threads=2`, harness's doc pre-clean,
  sqlx flags, the launcher bridge-image build) — carried verbatim from the
  source repos.
- sqlx: per-crate `.sqlx` caches (no unified root cache). The online gate
  boots the crate's own schema — for launcher/harness BOTH the sandbox and
  own schemas from local crate paths — and runs `cargo sqlx prepare
  --check` against the crate's own cache. `SQLX_OFFLINE` is set exactly
  where the source CIs set it.
- `ci-required` is the stable aggregate required check.

## Releases (release-plz, workspace mode)

- Independent per-crate releases: one root `release-plz.toml`,
  `git_only = true`, `publish = false` — **no crates.io publishing, ever**.
- Per-crate tags `aioverload-<crate>-v<version>`, crate-local
  `CHANGELOG.md`, GitHub Releases via the release App token flow.
- Explicit per-crate versions in every manifest (no
  `version.workspace = true`), so tagging stays exact. `tools/xtask` is
  excluded (`release = false`).
- Conventional commits (`feat:`, `fix:`, `chore:`, `ci:`) — release-plz
  derives versions from them. Crate-scoped types are allowed, not mandated.
- Never edit an applied migration — ship a new migration file.

## Working method (unchanged)

- The orchestrator never implements: every implementation is delegated to a
  sub-agent, and every implementation is reviewed by a *different*
  sub-agent before it is accepted. Findings are fixed, then re-reviewed.
- Guard-first, dual-face async-first, versioned contracts, SQL-first
  Postgres, dynamic-by-default: the platform principles in the org
  AGENTS.md/ADRs apply per crate, unchanged.
- Push discipline: one repo, one protected `main`, explicit human
  authorization per push, never force-push, never rewrite `main`. Keep
  commits small and conventional.
- The org memory (`aioverload-org`) stays private and separate: update
  `state.md`, file round reports in `reports/`, record decisions as ADRs.
