#!/usr/bin/env bash
# Rotates the service tokens of the local stack: the bootstrap's identities
# phase re-exchanges the stored machine API keys for fresh tokens through
# the guarded IAM face on `app-api` (this stack's tokens live 12h — see
# config/app.toml) and rewrites the token env files; all four `app-api` /
# `app-worker` replicas are then recreated (one at a time so the gateway
# and command faces stay served) to pick the fresh files up. There is no
# token manager: rotation is this explicit, operator-driven gesture.
set -euo pipefail

# Git Bash (MSYS) rewrites Unix-looking arguments into Windows paths; the
# container paths of the bootstrap invocation must reach docker untouched.
export MSYS_NO_PATHCONV=1

# The bootstrap one-shot writes the bind-mounted secrets as the host user
# on native Linux (an explicit STACK_UID/GID, e.g. the CI's, wins). On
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

"${COMPOSE[@]}" up -d --force-recreate --wait app-worker-2 app-api-2
"${COMPOSE[@]}" up -d --force-recreate --wait app-worker-1 app-api-1

echo "the service tokens are rotated; all four app replicas were recreated and are healthy"
