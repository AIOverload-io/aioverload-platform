#!/usr/bin/env bash
# Boots the local stack in phases (ADR-0032 M1b, ADR-0038/ADR-0039 M2
# cutover):
#   0. secrets        — generated once (secrets-init.sh refuses to overwrite)
#   1. infra          — postgres, nats, seaweedfs
#   2. app (bootstrap)— the single control plane (api + worker) migrates the
#                       six domain stores, syncs the composite Cedar
#                       policies and bootstraps the day-one admin
#   3. identities     — the bootstrap one-shot through the app's guarded
#                       face: machine principals, API keys, service tokens,
#                       the artifacts bucket
#   4. app+harness    — recreate `app` with the minted service tokens and
#                       start the separately deployed `harness`
#   5. definitions    — the bootstrap one-shot: story-refinement and
#                       story-implementation, published through the app's
#                       guarded workflows API with the admin token
#   6. gateway        — the API gateway (ADR-0032 §4), the sole published
#                       port, after the app it routes to
#
# The script is resumable: every phase is idempotent, so re-running it after
# an interruption continues where the stack stands. It never recreates keys
# or principals that already exist (the bootstrap reuses its state).
set -euo pipefail

# Git Bash (MSYS) rewrites Unix-looking arguments into Windows paths; the
# container paths of the bootstrap invocation must reach docker untouched.
export MSYS_NO_PATHCONV=1

# The one-shots that write/read the bind-mounted secrets run as the host
# user on native Linux, so a checkout's 0700 secrets dir stays
# writable/readable (an explicit STACK_UID/GID, e.g. the CI's, wins). On
# MSYS/Git Bash (Docker Desktop) the default uid is kept: the share maps
# host files for any container uid, and container-created files stay
# readable across runs.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *)
        export STACK_UID="${STACK_UID:-$(id -u)}"
        export STACK_GID="${STACK_GID:-$(id -g)}"
        ;;
esac

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$STACK_DIR"
COMPOSE=(docker compose -f compose.yml)

echo "== phase 0: secrets =="
if [ -d secrets ] && [ -n "$(ls -A secrets 2>/dev/null)" ]; then
    echo "secrets already present — skipping generation (secrets-init.sh refuses to overwrite)"
else
    bash secrets-init.sh
fi

echo "== phase 0.5: the images (cached when nothing changed) =="
# --profile bootstrap: `docker compose build` alone skips the profiled
# bootstrap service, so an iam-cli change would leave its image stale
# while the app rebuilds (agent-14 S2).
"${COMPOSE[@]}" --profile bootstrap build

echo "== phase 1: infra (postgres, nats, seaweedfs) =="
"${COMPOSE[@]}" up -d --wait postgres nats seaweedfs

echo "== phase 2: the control plane (migrations, Cedar policies, day-one admin) =="
"${COMPOSE[@]}" up -d --wait app

echo "== phase 3: identities (machine principals, tokens, bucket) =="
# The admin login name rides a file so a rotated local admin keeps working
# (default `admin` for secrets dirs that predate the file).
ADMIN_USERNAME="$(cat secrets/bootstrap/admin-username 2>/dev/null || printf 'admin')"
"${COMPOSE[@]}" run --rm bootstrap stack-bootstrap identities \
    --iam-url http://app:8960 \
    --admin-username "$ADMIN_USERNAME" \
    --admin-password-file /secrets/bootstrap/admin-password \
    --machines-file /opt/aioverload/machines.json \
    --state-file /secrets/bootstrap/state.json \
    --env-dir /secrets/env \
    --s3-endpoint http://seaweedfs:8333 \
    --s3-bucket artifacts

echo "== phase 4: recreate the app with its service tokens, then the harness =="
"${COMPOSE[@]}" up -d --force-recreate --wait app
"${COMPOSE[@]}" up -d --wait harness

echo "== phase 5: the workflow definitions =="
"${COMPOSE[@]}" run --rm bootstrap stack-bootstrap definitions \
    --iam-url http://app:8960 \
    --admin-username "$ADMIN_USERNAME" \
    --admin-password-file /secrets/bootstrap/admin-password \
    --workflows-url http://app:8960 \
    --definitions-dir /opt/aioverload/definitions

echo "== phase 6: the gateway =="
"${COMPOSE[@]}" up -d --wait gateway

echo "== the stack is up =="
"${COMPOSE[@]}" ps
