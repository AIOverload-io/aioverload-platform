#!/usr/bin/env bash
# Boots the local stack in phases (ADR-0032 M1b, ADR-0038/ADR-0039 M3
# Compose HA):
#   0. secrets        — generated once (secrets-init.sh refuses to overwrite)
#   1. infra          — postgres, nats, seaweedfs
#   2. worker-1 boot  — ONE worker migrates the six domain stores + DBOS
#                       schema, syncs the composite Cedar policies and
#                       bootstraps the day-one admin (serial first boot: no
#                       concurrent migration/admin race)
#   3. api-1+identities — app-api-1 serves the guarded HTTP face while the
#                       bootstrap one-shot mints machine principals, API
#                       keys, service tokens and the artifacts bucket
#   4. full replicas  — recreate worker-1 + api-1 with the minted service
#                       tokens, then start worker-2, api-2 and the
#                       separately deployed harness
#   5. definitions    — the bootstrap one-shot: story-refinement and
#                       story-implementation, published through the guarded
#                       workflows API with the admin token
#   6. gateway        — the API gateway (ADR-0032 §4), the sole published
#                       port, load-balancing both API replicas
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

echo "== phase 2: worker-1 first boot (migrations, Cedar policies, day-one admin) =="
"${COMPOSE[@]}" up -d --wait app-worker-1

echo "== phase 3: api-1 + identities (machine principals, tokens, bucket) =="
"${COMPOSE[@]}" up -d --wait app-api-1
# The admin login name rides a file so a rotated local admin keeps working
# (default `admin` for secrets dirs that predate the file).
ADMIN_USERNAME="$(cat secrets/bootstrap/admin-username 2>/dev/null || printf 'admin')"
"${COMPOSE[@]}" run --rm bootstrap stack-bootstrap identities \
    --iam-url http://app-api:8960 \
    --admin-username "$ADMIN_USERNAME" \
    --admin-password-file /secrets/bootstrap/admin-password \
    --machines-file /opt/aioverload/machines.json \
    --state-file /secrets/bootstrap/state.json \
    --env-dir /secrets/env \
    --s3-endpoint http://seaweedfs:8333 \
    --s3-bucket artifacts

echo "== phase 4: all four app replicas with minted tokens, then the harness =="
"${COMPOSE[@]}" up -d --force-recreate --wait app-worker-1 app-api-1
"${COMPOSE[@]}" up -d --wait app-worker-2 app-api-2 harness

echo "== phase 5: the workflow definitions =="
"${COMPOSE[@]}" run --rm bootstrap stack-bootstrap definitions \
    --iam-url http://app-api:8960 \
    --admin-username "$ADMIN_USERNAME" \
    --admin-password-file /secrets/bootstrap/admin-password \
    --workflows-url http://app-api:8960 \
    --definitions-dir /opt/aioverload/definitions

echo "== phase 6: the gateway =="
"${COMPOSE[@]}" up -d --wait gateway

echo "== the stack is up =="
"${COMPOSE[@]}" ps
