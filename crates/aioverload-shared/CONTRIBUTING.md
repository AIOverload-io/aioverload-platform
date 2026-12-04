# Contributing

## Ground rules

- `main` is protected: changes land through pull requests only. Required
  checks: `fmt`, `clippy`, `test`, `audit`. Force pushes and merge commits are
  blocked (linear history: squash or rebase merges).
- Never bypass a red check.

## Commit messages

Conventional commits only — the release automation parses them:

```
feat: add X            # minor bump (pre-1.0)
fix: handle Y          # patch bump
feat!: breaking Z      # `!` or a BREAKING CHANGE footer — minor bump pre-1.0
docs:, chore:, test:, refactor:, perf:
```

Releases are cut by release-plz from these commits; versioning starts at
0.1.0. The release bot opens a version-bump PR; merging it produces the tag
and the GitHub release.

## Before you push

```
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
```

## Tests

Non-trivial logic ships with its test in the same PR. Telemetry behavioral
tests live in `tests/telemetry.rs` (own process; one global subscriber).
