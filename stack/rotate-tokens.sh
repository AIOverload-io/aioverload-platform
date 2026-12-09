#!/usr/bin/env bash
# Rotates the service tokens of the local stack: the bootstrap's identities
# phase re-exchanges the stored machine API keys for fresh tokens (this
# stack's tokens live 12h — see config/iam.toml) and rewrites the token env
# files; the token-consuming daemons are then recreated so they pick the
# fresh files up. No token manager is built: rotation is this explicit,
# operator-driven gesture.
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
    --iam-url http://iam:8080 \
    --admin-username "$ADMIN_USERNAME" \
    --admin-password-file /secrets/bootstrap/admin-password \
    --machines-file /opt/aioverload/machines.json \
    --state-file /secrets/bootstrap/state.json \
    --env-dir /secrets/env \
    --s3-endpoint http://seaweedfs:8333 \
    --s3-bucket artifacts

"${COMPOSE[@]}" up -d --force-recreate --wait launcher workflows workitems github-connector

echo "the service tokens are rotated; the four token-consuming daemons were recreated and are healthy"
