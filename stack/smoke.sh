#!/usr/bin/env bash
# The replayable deployment smoke of the standalone stack (ADR-0032 M1b).
# Run after up.sh; safe to re-run. Proves, against the live stack:
#
#   1. the ten permanent containers are healthy;
#   2. no daemon publishes a host port;
#   3. the NATS ACL matrix holds (smoke/nats-acl.sh: per-service positive
#      and negative proofs, wrong password refused);
#   4. the guarded HTTP faces, the minted tokens, the definitions and the
#      audit trail (smoke/http-audit.sh);
#   5. no secret value appears in any container log;
#   6. git ignores the secrets directory.
#
# It cleans up its one-shot containers and leaves the stack running.
set -euo pipefail

# Git Bash (MSYS) rewrites Unix-looking arguments into Windows paths; keep
# the container paths of the compose invocations untouched.
export MSYS_NO_PATHCONV=1

# The one-shots that read the bind-mounted secrets run as the host user on
# native Linux, so a checkout's 0700 secrets dir stays readable (an
# explicit STACK_UID/GID, e.g. the CI's, wins). On MSYS/Git Bash (Docker
# Desktop) the default uid is kept: the share maps host files for any
# container uid, and container-created files stay readable across runs.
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

echo "== 1. the ten permanent containers are healthy =="
EXPECTED="postgres nats seaweedfs iam sandbox harness launcher workflows workitems github-connector"
PS="$("${COMPOSE[@]}" ps --format '{{.Name}} {{.Status}}')"
for name in $EXPECTED; do
    line="$(echo "$PS" | grep "aioverload-stack-$name-" || true)"
    if [ -z "$line" ]; then
        echo "FAIL: $name is not running"
        exit 1
    fi
    case "$line" in
        *healthy*) echo "ok: $name is healthy" ;;
        *) echo "FAIL: $name is not healthy: $line"; exit 1 ;;
    esac
done

echo "== 2. no daemon publishes a host port =="
PORTS="$("${COMPOSE[@]}" ps --format '{{.Name}} {{.Ports}}')"
if echo "$PORTS" | grep -E '0\.0\.0\.0:|\]?:[0-9]+->' ; then
    echo "FAIL: a host port is published"
    exit 1
fi
echo "ok: no host port is published"

echo "== 3. the NATS ACL proofs =="
"${COMPOSE[@]}" run --rm smoke-nats

echo "== 4. the HTTP, token, definitions and audit proofs =="
"${COMPOSE[@]}" run --rm smoke-http

echo "== 5. no secret value appears in any container log =="
LOGS="$("${COMPOSE[@]}" logs --no-color 2>&1)"

# The scan is proven to bite before it is trusted: a synthetic marker is
# written to a throwaway one-shot's log and the scan must flag it. The
# marker is not a real secret; the real values are never printed.
SYNTHETIC="synthetic-scan-probe-$(openssl rand -hex 8)"
docker rm -f aioverload-stack-scan-probe >/dev/null 2>&1 || true
"${COMPOSE[@]}" run --name aioverload-stack-scan-probe --entrypoint sh smoke-nats \
    -c "echo $SYNTHETIC" >/dev/null 2>&1 || true
PROBE_LOGS="$(docker logs aioverload-stack-scan-probe 2>&1 || true)"
docker rm -f aioverload-stack-scan-probe >/dev/null 2>&1 || true
if echo "$PROBE_LOGS" | grep -qF "$SYNTHETIC"; then
    echo "ok: the scan detects a synthetic marker in a container log"
else
    echo "FAIL: the scan cannot see a synthetic marker in a container log"
    exit 1
fi

leaked=0
# Every credential-shaped variable of the generated env files (any name
# carrying PASSWORD/TOKEN/SECRET/KEY — the Ed25519 signing key included);
# the public key and the key id are identifiers, not secrets, excluded.
while IFS= read -r line; do
    value="${line#*=}"
    # skip empties, placeholders and values too short to scan safely
    if [ "${#value}" -lt 8 ] || [ "$value" = "__PENDING_BOOTSTRAP__" ]; then
        continue
    fi
    if echo "$LOGS" | grep -qF "$value"; then
        var="${line%%=*}"
        echo "FAIL: the value of $var appears in the container logs"
        leaked=1
    fi
done <<EOF
$(grep -hE '(PASSWORD|TOKEN|SECRET|KEY)=' secrets/env/*.env secrets/postgres.env | grep -vE '_(PUBLIC_KEY|ACCESS_KEY_ID)=' || true)
EOF
if echo "$LOGS" | grep -q "PRIVATE KEY"; then
    echo "FAIL: a private key appears in the container logs"
    leaked=1
fi
if [ "$leaked" -ne 0 ]; then
    exit 1
fi
echo "ok: no secret value appears in the container logs"

echo "== 6. git ignores the secrets =="
if git check-ignore -q secrets; then
    echo "ok: stack/secrets is git-ignored"
else
    echo "FAIL: stack/secrets is not git-ignored"
    exit 1
fi
if [ -n "$(git status --porcelain -- secrets)" ]; then
    echo "FAIL: git sees the secrets directory"
    exit 1
fi
echo "ok: git sees nothing under stack/secrets"

echo "the deployment smoke passed"
