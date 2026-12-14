#!/usr/bin/env bash
# The replayable deployment smoke of the local stack (ADR-0032 M1b,
# ADR-0038/ADR-0039 M3 Compose HA). Run after up.sh; safe to re-run. Proves,
# against the live stack:
#
#   1. the nine permanent containers are healthy (postgres, nats, seaweedfs,
#      app-api-1, app-api-2, app-worker-1, app-worker-2, harness, gateway)
#      with deterministic distinct replica ids and ZERO standalone
#      daemon/portal/legacy single-app containers;
#   2. exactly one host port is published, loopback-only (the gateway);
#   3. the NATS ACL matrix holds (smoke/nats-acl.sh: per-role positive and
#      negative proofs, least-privilege app-api command/reply-only identity,
#      direct worker->sandbox and split workitems->Flow paths, wrong
#      password refused);
#   4. BOTH app-api replicas' composite /healthz, /openapi.json and
#      /v0/openapi/{module}, the restricted worker private HTTP face, the
#      guarded HTTP faces, the minted tokens, the definitions, a real
#      workflow approval + cancellation, a real Docker sandbox lifecycle
#      exercised across BOTH APIs with zero host residue, the harness
#      guarded path and the audit trail (smoke/http-audit.sh);
#   5. the gateway: the fixed routes load-balance to both APIs (no sticky
#      cookie) with the guards sovereign, the forbidden/private routes 404,
#      a forged webhook dies at forwardAuth without reaching the connector
#      route, a signed ping acks without a business run;
#   6. the Portal served by app-api: `/` and the assets serve with the
#      strict CSP, unknown paths 404, the API guards stay intact, ONLY the
#      two app-workers mount the Docker socket, and `harness` holds neither
#      the socket nor any other domain's credentials;
#   7. no secret value appears in any container log;
#   8. git ignores the secrets directory.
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

# The host-side curls of the gateway proofs: curl.exe is a native Windows
# binary and MSYS_NO_PATHCONV=1 (above) hands `/dev/null` to it verbatim —
# a write error. Use the native null device name there.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) CURL_DEVNULL="NUL" ;;
    *) CURL_DEVNULL="/dev/null" ;;
esac

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$STACK_DIR"
COMPOSE=(docker compose -f compose.yml)

# The compose project: COMPOSE_PROJECT_NAME overrides the committed
# top-level `name:` (confirmed: the environment variable wins), so an
# isolated acceptance stack (`aioverload-r3-…`) never touches the preserved
# default volumes. Every container-name assumption below derives from it;
# unset, the default project is exactly the historical `aioverload-stack`.
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-aioverload-stack}"

echo "== 1. the nine permanent containers are healthy and no standalone daemon exists =="
EXPECTED="postgres nats seaweedfs app-api-1 app-api-2 app-worker-1 app-worker-2 harness gateway"
PS="$("${COMPOSE[@]}" ps --format '{{.Service}} {{.Status}}')"
for name in $EXPECTED; do
    line="$(echo "$PS" | awk -v s="$name" '$1 == s {print; exit}')"
    if [ -z "$line" ]; then
        echo "FAIL: $name is not running"
        exit 1
    fi
    case "$line" in
        *healthy*) echo "ok: $name is healthy" ;;
        *) echo "FAIL: $name is not healthy: $line"; exit 1 ;;
    esac
done
ALL_SERVICES="$("${COMPOSE[@]}" ps -a --format '{{.Service}}')"
for retired in app iam sandbox launcher workflows workitems github-connector portal; do
    if echo "$ALL_SERVICES" | grep -qx "$retired"; then
        echo "FAIL: retired standalone/legacy container service $retired is present"
        exit 1
    fi
done
echo "ok: zero standalone daemon, portal or legacy single-app containers exist"

# Deterministic, distinct replica identities and split role flags.
for pair in "app-api-1:api-1:true:false" "app-api-2:api-2:true:false" \
            "app-worker-1:worker-1:false:true" "app-worker-2:worker-2:false:true"; do
    svc="${pair%%:*}"; rest="${pair#*:}"
    rid="${rest%%:*}"; rest="${rest#*:}"
    want_api="${rest%%:*}"; want_worker="${rest#*:}"
    cid="$("${COMPOSE[@]}" ps --format '{{.Name}}' | grep -F "$PROJECT_NAME-$svc-" | head -n 1)"
    env_json="$(docker inspect --format '{{json .Config.Env}}' "$cid")"
    for kv in "APP_REPLICA__ID=$rid" "APP_ROLES__API=$want_api" "APP_ROLES__WORKER=$want_worker"; do
        if echo "$env_json" | grep -qF "\"$kv\""; then
            echo "ok: $svc carries $kv"
        else
            echo "FAIL: $svc misses $kv in its environment"
            exit 1
        fi
    done
done

echo "== 2. exactly one host port is published, loopback-only (the gateway) =="
PORTS="$("${COMPOSE[@]}" ps --format '{{.Name}} {{.Ports}}')"
PUBLISHED="$(echo "$PORTS" | grep -E ':[0-9]+->' || true)"
COUNT="$(echo "$PUBLISHED" | grep -c . || true)"
if [ "$COUNT" -ne 1 ]; then
    echo "FAIL: expected exactly one published host port, found $COUNT:"
    echo "$PUBLISHED"
    exit 1
fi
case "$PUBLISHED" in
    *gateway*"127.0.0.1:8080->8080/tcp"*)
        echo "ok: the gateway alone publishes 127.0.0.1:8080" ;;
    *)
        echo "FAIL: the one published port is not the gateway's loopback: $PUBLISHED"
        exit 1 ;;
esac

echo "== 3. the NATS ACL proofs =="
"${COMPOSE[@]}" run --rm smoke-nats

echo "== 4. the HTTP, token, workflow, sandbox, harness and audit proofs =="
if HTTP_OUT="$("${COMPOSE[@]}" run --rm smoke-http 2>&1)"; then
    echo "$HTTP_OUT"
else
    rc=$?
    echo "$HTTP_OUT"
    exit "$rc"
fi
ENV_RESOURCES="$(echo "$HTTP_OUT" | sed -n 's/^SMOKE_ENV_RESOURCES //p' | tail -n 1)"
if [ -z "$ENV_RESOURCES" ]; then
    echo "FAIL: smoke-http did not report its sandbox resource names"
    exit 1
fi
read -r ENV_CONTAINER ENV_NETWORK ENV_VOLUME <<< "$ENV_RESOURCES"
if docker inspect "$ENV_CONTAINER" >/dev/null 2>&1 \
    || docker network inspect "$ENV_NETWORK" >/dev/null 2>&1 \
    || docker volume inspect "$ENV_VOLUME" >/dev/null 2>&1; then
    echo "FAIL: sandbox resources survived teardown ($ENV_RESOURCES)"
    exit 1
fi
echo "ok: the smoke sandbox container, network and volume are gone from Docker"

echo "== 5. the gateway proofs (the loopback entrypoint) =="
GW="http://127.0.0.1:8080"
ITEM_UUID="0192c0de-0000-7000-8000-000000000000"

# 5.1 the anonymous guarded read via the gateway -> 401 (a declared GET
# route, so the answer is the authentication 401, not the undeclared 403)
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/v0/items/$ITEM_UUID")
if [ "$code" = "401" ]; then echo "ok: anonymous /v0/items via the gateway -> 401"; else echo "FAIL: anonymous /v0/items via the gateway -> $code (want 401)"; exit 1; fi

# 5.2 the routes the gateway must never serve -> 404 (no router matches;
# the verify endpoint and the app-private composite probes/docs stay
# internal). `/` is NOT in this list: it serves the portal (proven in
# section 6).
for path in /v0/definitions /v0/envs /v0/sessions /v0/harnesses /webhooks/github/verify /healthz /openapi.json /v0/openapi/iam /no-such-route; do
    code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW$path")
    if [ "$code" != "404" ]; then echo "FAIL: GET $path via the gateway -> $code (want 404)"; exit 1; fi
done
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -X POST "$GW/webhooks/github/verify")
if [ "$code" != "404" ]; then echo "FAIL: POST /webhooks/github/verify via the gateway -> $code (want 404)"; exit 1; fi
echo "ok: the forbidden, private and unknown routes -> 404"

# 5.2b the segment-collision probes: a lookalike prefix is NOT forwarded
# (the 404 is the gateway's — a forwarded collision would answer the
# guard's 403)
for path in /v0/itemsx /v0/auditXYZ /v0/tokens/exchangeFOO /v0/agentsx /v0/projectsx /v0/executionsx /v0/delegationsx /v0/principalsx; do
    code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW$path")
    if [ "$code" != "404" ]; then echo "FAIL: GET $path via the gateway -> $code (want 404 — a forwarded collision answers 403)"; exit 1; fi
done
echo "ok: the segment-collision probes -> 404 (never forwarded)"

# 5.2c the delegation and principals doors are routed AND guarded: an
# anonymous call dies at iam's authentication (401), never at the gateway
# (404) — the human's assignment journey and the admin's user management
# ride the gateway like every other guarded call
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -X POST "$GW/v0/delegations" \
    -H 'content-type: application/json' \
    --data '{"agent_name":"smoke-probe","scopes":["events.agent"]}')
if [ "$code" = "401" ]; then echo "ok: anonymous POST /v0/delegations via the gateway -> 401"; else echo "FAIL: anonymous POST /v0/delegations via the gateway -> $code (want 401 — 404 means the route is not forwarded)"; exit 1; fi
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/v0/principals")
if [ "$code" = "401" ]; then echo "ok: anonymous GET /v0/principals via the gateway -> 401"; else echo "FAIL: anonymous GET /v0/principals via the gateway -> $code (want 401 — 404 means the route is not forwarded)"; exit 1; fi

# 5.3 the admin exchange and an authenticated read ride the gateway (the
# login name rides a file so a rotated local admin keeps working); the
# load balancer sets NO sticky-session cookie.
ADMIN_PASSWORD=$(cat secrets/bootstrap/admin-password)
ADMIN_USERNAME=$(cat secrets/bootstrap/admin-username 2>/dev/null || echo admin)
EXCHANGE_HEADERS="$(mktemp)"
ADMIN_TOKEN=$(curl -s -D "$EXCHANGE_HEADERS" -X POST "$GW/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}" \
    | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
if grep -iq '^set-cookie:' "$EXCHANGE_HEADERS"; then
    rm -f "$EXCHANGE_HEADERS"
    echo "FAIL: the gateway set a sticky-session cookie"
    exit 1
fi
rm -f "$EXCHANGE_HEADERS"
if [ -z "$ADMIN_TOKEN" ]; then echo "FAIL: the admin exchange via the gateway returned no token"; exit 1; fi
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -H "Authorization: Bearer $ADMIN_TOKEN" "$GW/v0/projects")
if [ "$code" = "200" ]; then echo "ok: the admin exchange and an authenticated read ride the gateway (no sticky cookie)"; else echo "FAIL: authenticated /v0/projects via the gateway -> $code (want 200)"; exit 1; fi

# 5.4 the gateway-probe denial is audited (the bus relay is asynchronous,
# so the read retries briefly; `since` keeps the proof unambiguous across
# reruns)
SINCE="$(date -u -d '5 seconds ago' +%Y-%m-%dT%H:%M:%SZ)"
curl -s -o "$CURL_DEVNULL" "$GW/v0/items/$ITEM_UUID"
attempt=0
audited=""
while [ "$attempt" -lt 15 ]; do
    attempt=$((attempt + 1))
    AUDIT=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$GW/v0/audit?kind=deny&since=$SINCE&limit=500")
    if echo "$AUDIT" | grep -q '"workitems-service"'; then audited=yes; break; fi
    sleep 1
done
if [ -n "$audited" ]; then echo "ok: the gateway-probe denial is audited"; else echo "FAIL: no workitems denial audited after the gateway probe"; exit 1; fi

# 5.5 the webhook HMAC gates at forwardAuth: a forged delivery dies with a
# 401 and never reaches the app's webhook route (its delivery id appears in
# no log); a signed ping acks 200 without a ledger row, a workflow or a log
# line
WEBHOOK_SECRET="$(grep '^GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET=' secrets/env/app.env | cut -d= -f2-)"
if [ -z "$WEBHOOK_SECRET" ]; then echo "FAIL: no webhook secret in secrets/env/app.env"; exit 1; fi
PING_BODY='{"zen":"aioverload stack smoke"}'
DELIVERY_BAD="smoke-bad-$(openssl rand -hex 8)"
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -X POST "$GW/webhooks/github" \
    -H "x-github-delivery: $DELIVERY_BAD" \
    -H "x-github-event: issues" \
    -H "x-hub-signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000" \
    -H 'content-type: application/json' \
    --data "$PING_BODY")
if [ "$code" = "401" ]; then echo "ok: a forged webhook delivery -> 401 at the gateway"; else echo "FAIL: a forged webhook delivery -> $code (want 401)"; exit 1; fi

EXECS_BEFORE=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$GW/v0/executions" | { grep -o '"execution_id"' || true; } | wc -l)
SIG_HEX="$(printf '%s' "$PING_BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $NF}')"
DELIVERY_PING="smoke-ping-$(openssl rand -hex 8)"
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -X POST "$GW/webhooks/github" \
    -H "x-github-delivery: $DELIVERY_PING" \
    -H "x-github-event: ping" \
    -H "x-hub-signature-256: sha256=$SIG_HEX" \
    -H 'content-type: application/json' \
    --data "$PING_BODY")
if [ "$code" = "200" ]; then echo "ok: a signed ping -> 200 through forwardAuth and the re-verification"; else echo "FAIL: a signed ping -> $code (want 200)"; exit 1; fi
sleep 2
EXECS_AFTER=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$GW/v0/executions" | { grep -o '"execution_id"' || true; } | wc -l)
if [ "$EXECS_AFTER" -ne "$EXECS_BEFORE" ]; then echo "FAIL: the signed ping moved the executions count ($EXECS_BEFORE -> $EXECS_AFTER)"; exit 1; fi
echo "ok: the signed ping started no workflow run"

sleep 1
APP_LOGS="$("${COMPOSE[@]}" logs --no-color app-api-1 app-api-2 app-worker-1 app-worker-2 2>&1)"
if echo "$APP_LOGS" | grep -qF "$DELIVERY_BAD"; then
    echo "FAIL: the forged delivery id appears in the app logs (it reached the webhook route)"
    exit 1
fi
if echo "$APP_LOGS" | grep -qF "$DELIVERY_PING"; then
    echo "FAIL: the ping delivery id appears in the app logs"
    exit 1
fi
echo "ok: neither delivery id appears in the app logs"

# 5.6 the gateway never logs credentials: a synthetic signature and bearer
# ride one probe each; the log scan below must not find them
SYNTH_SIG="sha256=synthetic$(openssl rand -hex 8)"
SYNTH_BEARER="synthetic$(openssl rand -hex 8)"
curl -s -o "$CURL_DEVNULL" -X POST "$GW/webhooks/github" \
    -H "x-hub-signature-256: $SYNTH_SIG" \
    -H 'content-type: application/json' \
    --data "$PING_BODY"
curl -s -o "$CURL_DEVNULL" -H "Authorization: Bearer $SYNTH_BEARER" "$GW/v0/projects"

echo "== 6. the portal served by app-api, and the single-owner credential posture =="

# 6.1 the index serves through the gateway with the strict CSP
INDEX_HEADERS="$(curl -s -o "$CURL_DEVNULL" -D - "$GW/")"
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/")
if [ "$code" = "200" ]; then echo "ok: GET / via the gateway -> 200"; else echo "FAIL: GET / via the gateway -> $code (want 200)"; exit 1; fi
if echo "$INDEX_HEADERS" | grep -iq '^content-security-policy: default-src .self.'; then
    echo "ok: the index carries the strict self-only CSP"
else
    echo "FAIL: the index misses the strict CSP: $INDEX_HEADERS"
    exit 1
fi
if curl -s "$GW/" | grep -q 'AiOverload Portal'; then
    echo "ok: the index is the portal page"
else
    echo "FAIL: GET / did not return the portal page"
    exit 1
fi

# 6.2 the assets serve; anything else under the portal prefixes is the
# portal's own 404 (never a proxy, never a directory)
for path in /assets/styles.css /assets/api.js /assets/app.js; do
    code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW$path")
    if [ "$code" = "200" ]; then echo "ok: GET $path -> 200"; else echo "FAIL: GET $path -> $code (want 200)"; exit 1; fi
done
for path in /assets/unknown.js /assets/ /portal-admin; do
    code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW$path")
    if [ "$code" != "404" ]; then echo "FAIL: GET $path via the gateway -> $code (want 404)"; exit 1; fi
done
echo "ok: the unknown portal paths -> 404"

# 6.3 the API guards stay intact beside the portal routes: an anonymous
# read is still the guard's 401, and the API 404 list of section 5.2 held
code=$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/v0/projects")
if [ "$code" = "401" ]; then echo "ok: anonymous /v0/projects via the gateway -> 401 (the guards stay sovereign)"; else echo "FAIL: anonymous /v0/projects via the gateway -> $code (want 401)"; exit 1; fi

# 6.4 ONLY `app-worker-1` and `app-worker-2` mount the Docker socket; the
# APIs, gateway and infra never do; `harness` is non-root, has no socket
# and holds no other domain's database URL, the token signing key or the
# Postgres superuser password
HARNESS_CONTAINER="$("${COMPOSE[@]}" ps --format '{{.Service}} {{.Name}}' | awk '$1 == "harness" {print $2; exit}')"
if [ -z "$HARNESS_CONTAINER" ]; then
    echo "FAIL: the harness container is not running"
    exit 1
fi
for name in $EXPECTED; do
    cid="$("${COMPOSE[@]}" ps --format '{{.Service}} {{.Name}}' | awk -v s="$name" '$1 == s {print $2; exit}')"
    [ -n "$cid" ] || continue
    mounts="$(docker inspect --format '{{json .Mounts}}' "$cid")"
    case "$name" in
        app-worker-1|app-worker-2)
            if ! echo "$mounts" | grep -q 'docker.sock'; then
                echo "FAIL: $name does not mount the Docker socket"
                exit 1
            fi
            ;;
        *)
            if echo "$mounts" | grep -q 'docker.sock'; then
                echo "FAIL: $name mounts the Docker socket (only app-worker-1/2 may)"
                exit 1
            fi
            ;;
    esac
    case "$name" in
        app-api-*|app-worker-*)
            app_env="$(docker inspect --format '{{json .Config.Env}}' "$cid")"
            if echo "$app_env" | grep -q 'PRIVATE KEY'; then
                echo "FAIL: the GitHub App private key appears in $name's inspectable env"
                exit 1
            fi
            ;;
    esac
done
echo "ok: only app-worker-1 and app-worker-2 mount the Docker socket (and the App PEM stays out of docker inspect)"

HARNESS_USER="$(docker inspect --format '{{.Config.User}}' "$HARNESS_CONTAINER")"
if [ "$HARNESS_USER" != "aioverload" ]; then
    echo "FAIL: the harness runs as '$HARNESS_USER' instead of the non-root aioverload user"
    exit 1
fi
HARNESS_ENV="$(docker inspect --format '{{json .Config.Env}}' "$HARNESS_CONTAINER")"
if echo "$HARNESS_ENV" | grep -qE '(IAM_TOKEN__SIGNING_KEY|IAM_BOOTSTRAP__ADMIN_PASSWORD|POSTGRES_PASSWORD|SANDBOX_DB__URL|LAUNCHER_DB__URL|WORKFLOWS_DB__URL|WORKITEMS_DB__URL|GITHUB_CONNECTOR_DB__URL|WEBHOOK_SECRET)'; then
    echo "FAIL: the harness carries a control-plane credential outside its own boundary"
    exit 1
fi
echo "ok: the harness is non-root and holds neither the socket nor any control-plane credential"

echo "== 7. no secret value appears in any container log =="
LOGS="$("${COMPOSE[@]}" logs --no-color 2>&1)"

# The scan is proven to bite before it is trusted: a synthetic marker is
# written to a throwaway one-shot's log and the scan must flag it. The
# marker is not a real secret; the real values are never printed.
SYNTHETIC="synthetic-scan-probe-$(openssl rand -hex 8)"
docker rm -f "$PROJECT_NAME-scan-probe" >/dev/null 2>&1 || true
"${COMPOSE[@]}" run --name "$PROJECT_NAME-scan-probe" --entrypoint sh smoke-nats \
    -c "echo $SYNTHETIC" >/dev/null 2>&1 || true
PROBE_LOGS="$(docker logs "$PROJECT_NAME-scan-probe" 2>&1 || true)"
docker rm -f "$PROJECT_NAME-scan-probe" >/dev/null 2>&1 || true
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
if echo "$LOGS" | grep -qF "$SYNTH_SIG"; then
    echo "FAIL: a signature header value appears in the container logs"
    leaked=1
fi
if echo "$LOGS" | grep -qF "$SYNTH_BEARER"; then
    echo "FAIL: an Authorization header value appears in the container logs"
    leaked=1
fi
if [ "$leaked" -ne 0 ]; then
    exit 1
fi
echo "ok: no secret value appears in the container logs"

echo "== 8. git ignores the secrets =="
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
