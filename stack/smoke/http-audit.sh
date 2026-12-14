#!/bin/sh
# The guarded-HTTP, token, workflow, sandbox, harness and audit proofs of
# the local stack (ADR-0032 M1b, ADR-0038/ADR-0039 M3 Compose HA), run as a
# one-shot on the private network:
#
# 1. the app-owned composite /healthz and /openapi.json answer on BOTH
#    app-api replicas directly (plus /v0/openapi/{module}), the workers'
#    private :8961 face serves only /healthz + guarded sandbox routes, and
#    every hosted module's guarded face plus the separately deployed
#    harness deny the anonymous caller with 401 (each 401 an audited guard
#    decision);
# 2. the bootstrap-minted service tokens are VALID (a 403, not a 401, on
#    iam's org-admin route) and NONE of the four machines is an org-admin
#    (the least-privilege proof); a garbage token is a 401;
# 3. the two committed workflow definitions are published and listed
#    through the app's guarded workflows API;
# 4. iam's audit trail carries a denied decision from every module — the
#    per-module audit outbox + worker relay proof, end to end (the
#    connector's comes from the forged command of nats-acl.sh);
# 5. real journeys across the split APIs: admin vs outsider matrix on
#    Factory items/projects, a real DBOS workflow execution (pending
#    approval, outsider denial, human approval to `completed`, plus a
#    timer execution cancelled to `cancelled`), a real Docker sandbox
#    environment exercised across app-api-1 and app-api-2 (create, read,
#    list, idempotent NATS exec, streaming worker-HTTP exec, file
#    round-trip, destroy), and the harness's guarded session read backed by
#    the APIs' IAM.
#
# Secrets (the admin password, the service tokens) are read from the
# mounted secrets and never printed.
set -eu

APP="http://app-api:8960"
HARNESS="http://harness:8910"
failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

expect_status() {
    desc="$1"; want="$2"; shift 2
    code=$(curl -s -o /tmp/smoke-last-body -w '%{http_code}' "$@")
    if [ "$code" = "$want" ]; then
        pass "$desc -> $want"
    else
        bad "$desc -> $code (want $want): $(head -c 300 /tmp/smoke-last-body 2>/dev/null || true)"
    fi
}

expect_401() {
    desc="$1"; url="$2"
    expect_status "$desc" 401 "$url"
}

json_field() {
    sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" "$1" | head -n 1
}

# 1. the app-owned composite probes and docs (public read-only on BOTH
# app-api replicas directly), plus the workers' restricted private face.
for api in http://app-api-1:8960 http://app-api-2:8960 "$APP"; do
    expect_status "$api composite /healthz" 200 "$api/healthz"
    if grep -q '"status":"ok"' /tmp/smoke-last-body; then
        pass "$api composite /healthz reports ok"
    else
        bad "$api composite /healthz did not report ok"
    fi
    expect_status "$api composite /openapi.json" 200 "$api/openapi.json"
done
expect_status "worker-1 private /healthz" 200 "http://app-worker-1:8961/healthz"
expect_status "worker-2 private /healthz" 200 "http://app-worker-2:8961/healthz"
expect_status "the worker private face guard-denies non-sandbox routes (undeclared contract)" 403 "http://app-worker:8961/v0/principals"
expect_status "the worker private face guard-denies the Portal" 403 "http://app-worker:8961/"
if grep -q 'no action/resource contract is declared' /tmp/smoke-last-body; then
    pass "the worker private face denies undeclared routes at the guard"
else
    bad "the worker private face refusal was not the guard's undeclared-contract denial"
fi
expect_status "app composite /openapi.json" 200 "$APP/openapi.json"
for path in /healthz /v0/principals /v0/agents /v0/executions /v0/items /v0/envs /webhooks/github; do
    if grep -q "\"$path\"" /tmp/smoke-last-body; then
        pass "composite OpenAPI covers $path"
    else
        bad "composite OpenAPI misses $path"
    fi
done
for module in iam launcher workflows workitems sandbox connectors; do
    expect_status "app /v0/openapi/$module" 200 "$APP/v0/openapi/$module"
done
expect_status "app /v0/openapi/not-a-module" 404 "$APP/v0/openapi/not-a-module"
expect_status "harness /healthz" 200 "$HARNESS/healthz"

# The hosted modules' guarded faces deny the anonymous caller (declared GET
# routes, so the answer is the authentication 401, not the undeclared 403).
expect_401 "iam" "$APP/v0/principals"
expect_401 "sandbox" "$APP/v0/envs"
expect_401 "harness" "$HARNESS/v0/sessions/0192c0de-0000-7000-8000-000000000000"
expect_401 "launcher" "$APP/v0/agents/0192c0de-0000-7000-8000-000000000000"
expect_401 "workflows" "$APP/v0/executions"
expect_401 "workitems" "$APP/v0/items/0192c0de-0000-7000-8000-000000000000"
expect_status "github-connector webhook (unsigned)" 401 -X POST "$APP/webhooks/github"

# 2. the minted service tokens verify and are not org-admin.
token_of() {
    grep "^$2=" "/secrets/env/$1" | cut -d= -f2-
}
expect_token_not_admin() {
    desc="$1"; token="$2"
    expect_status "$desc: the token verifies and is not an org-admin" 403 -H "Authorization: Bearer $token" "$APP/v0/principals"
}
expect_token_not_admin "workitems-service" "$(token_of workitems-service.token.env WORKITEMS_IAM__SERVICE_TOKEN)"
expect_token_not_admin "workflows-service" "$(token_of workflows-service.token.env WORKFLOWS_IAM__SERVICE_TOKEN)"
expect_token_not_admin "github-connector" "$(token_of github-connector-service.token.env GITHUB_CONNECTOR_IAM__SERVICE_TOKEN)"
expect_token_not_admin "launcher-service" "$(token_of launcher-service.token.env LAUNCHER_SANDBOX__SERVICE_TOKEN)"
expect_status "a garbage token" 401 -H "Authorization: Bearer v4.public.garbage" "$APP/v0/principals"

# The admin token, for the definitions, journeys and audit reads. The
# one-field extraction rides the fixed exchange response shape. The login
# name rides a file so a rotated local admin keeps working (default admin).
ADMIN_PASSWORD=$(cat /secrets/bootstrap/admin-password)
ADMIN_USERNAME=$(cat /secrets/bootstrap/admin-username 2>/dev/null || echo admin)
curl -s -o /tmp/smoke-admin.json -X POST "$APP/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}"
ADMIN_TOKEN=$(json_field /tmp/smoke-admin.json token)
ADMIN_ID=$(json_field /tmp/smoke-admin.json principal_id)
if [ -n "$ADMIN_TOKEN" ] && [ -n "$ADMIN_ID" ]; then pass "the admin exchange"; else bad "the admin exchange returned no token"; fi
AUTH="Authorization: Bearer $ADMIN_TOKEN"

# 2b. the day-one admin holds the delegation scopes (the bootstrap's
# admin_scopes grant): iam's strict-subset rule refuses a delegation from a
# principal holding no scopes, so without this grant the human's
# assign-to-agent journey cannot start (M1-live).
aioverload-iam-cli --server-url "$APP" --token "$ADMIN_TOKEN" principals-get "$ADMIN_ID" > /tmp/smoke-admin-detail.json
if grep -q '"events.agent"' /tmp/smoke-admin-detail.json; then pass "the admin holds events.agent (the delegation scopes grant)"; else bad "the admin misses the events.agent scope"; fi
if grep -q '"events.run"' /tmp/smoke-admin-detail.json; then pass "the admin holds events.run (the delegation scopes grant)"; else bad "the admin misses the events.run scope"; fi

# 3. the two committed definitions are published.
expect_status "list workflow definitions" 200 -H "$AUTH" "$APP/v0/definitions"
if grep -q '"story-refinement"' /tmp/smoke-last-body; then pass "story-refinement is published"; else bad "story-refinement is missing"; fi
if grep -q '"story-implementation"' /tmp/smoke-last-body; then pass "story-implementation is published"; else bad "story-implementation is missing"; fi

# 4. the audit trail carries a deny from every module (the probes above and
# the forged command produced them); the bus relay is asynchronous, so the
# read retries briefly.
attempt=0
while [ "$attempt" -lt 15 ]; do
    attempt=$((attempt + 1))
    curl -s -o /tmp/smoke-audit.json -H "$AUTH" "$APP/v0/audit?kind=deny&limit=500"
    missing=""
    for source in sandbox-service harness-service launcher-service workflows-service workitems-service github-connector; do
        if ! grep -q "\"$source\"" /tmp/smoke-audit.json; then missing="$missing $source"; fi
    done
    if [ -z "$missing" ]; then break; fi
    sleep 1
done
for source in sandbox-service harness-service launcher-service workflows-service workitems-service github-connector; do
    if grep -q "\"$source\"" /tmp/smoke-audit.json; then pass "the audit trail carries a deny from $source"; else bad "no audit event from $source"; fi
done
if grep -q '"iam-service"' /tmp/smoke-audit.json; then pass "the audit trail carries iam's own decisions"; else bad "no audit event from iam-service"; fi

# 5. real single-owner journeys through the app.
RUN_TAG="$(date +%s)-$$"

# 5a. Factory admin vs outsider: the outsider is refused on every item and
# project route, the refused transition has zero effect, and the admin
# keeps access.
expect_status "create the smoke project" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/projects" -d "{\"name\":\"smoke-$RUN_TAG\"}"
PROJECT_ID=$(json_field /tmp/smoke-last-body id)
expect_status "create the smoke epic" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/items" \
    -d "{\"type_name\":\"epic\",\"title\":\"Smoke epic\",\"description\":\"smoke\",\"project_id\":\"$PROJECT_ID\"}"
EPIC_ID=$(json_field /tmp/smoke-last-body id)
expect_status "create the smoke story" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/items" \
    -d "{\"type_name\":\"story\",\"parent_id\":\"$EPIC_ID\",\"title\":\"Smoke story\",\"description\":\"smoke\",\"acceptance_criteria\":\"smoke\",\"project_id\":\"$PROJECT_ID\"}"
STORY_ID=$(json_field /tmp/smoke-last-body id)

OUTSIDER_NAME="smoke-outsider-$RUN_TAG"
OUTSIDER_PASSWORD="smoke-$(cat /proc/sys/kernel/random/uuid)"
expect_status "create the outsider human" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/principals" \
    -d "{\"kind\":\"human\",\"name\":\"$OUTSIDER_NAME\",\"password\":\"$OUTSIDER_PASSWORD\"}"
OUTSIDER_ID=$(json_field /tmp/smoke-last-body id)
curl -s -o /tmp/smoke-outsider.json -X POST "$APP/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$OUTSIDER_NAME\",\"password\":\"$OUTSIDER_PASSWORD\"}"
OUTSIDER_TOKEN=$(json_field /tmp/smoke-outsider.json token)
if [ -n "$OUTSIDER_TOKEN" ]; then pass "the outsider exchange"; else bad "the outsider exchange returned no token"; fi
OUT_AUTH="Authorization: Bearer $OUTSIDER_TOKEN"

expect_status "admin reads the smoke story" 200 -H "$AUTH" "$APP/v0/items/$STORY_ID"
INITIAL_STATUS=$(json_field /tmp/smoke-last-body status)
expect_status "outsider reads the smoke story" 403 -H "$OUT_AUTH" "$APP/v0/items/$STORY_ID"
expect_status "outsider reads the smoke project" 403 -H "$OUT_AUTH" "$APP/v0/projects/$PROJECT_ID"
expect_status "outsider transitions the smoke story" 403 -H "$OUT_AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/items/$STORY_ID/transition" -d '{"to":"cancelled"}'
expect_status "outsider publishes a workflow definition" 403 -H "$OUT_AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/definitions" -d '{"definition":{"name":"smoke-denied","version":1,"steps":[]}}'
expect_status "admin re-reads the smoke story after the denied transition" 200 -H "$AUTH" "$APP/v0/items/$STORY_ID"
if [ "$(json_field /tmp/smoke-last-body status)" = "$INITIAL_STATUS" ]; then
    pass "the denied outsider transition left the story unchanged ($INITIAL_STATUS)"
else
    bad "the denied outsider transition changed the story status"
fi

# 5b. Real workflow execution on the app's DBOS executor: approval gate,
# outsider denial, human approval to `completed`, then a timer execution
# cancelled to `cancelled`.
DEF_NAME="smoke-approval-$RUN_TAG"
expect_status "publish the smoke approval definition" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/definitions" \
    -d "{\"definition\":{\"name\":\"$DEF_NAME\",\"version\":1,\"steps\":[{\"id\":\"gate\",\"kind\":\"approval\",\"timeout_secs\":120,\"approval\":{\"approver\":\"$ADMIN_ID\",\"prompt\":\"Approve the smoke\"}},{\"id\":\"pause\",\"kind\":\"wait\",\"timeout_secs\":30,\"wait\":{\"type\":\"timer\",\"duration_secs\":1}}]}}"
EXEC_ID="0192c0de-0000-7000-8000-$(printf '%012x' "$(date +%s)")"
expect_status "start the approval execution" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/executions" \
    -d "{\"name\":\"$DEF_NAME\",\"version\":1,\"execution_id\":\"$EXEC_ID\",\"input\":{\"smoke\":true}}"
sleep 2
expect_status "outsider decides the pending approval" 403 -H "$OUT_AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/executions/$EXEC_ID/approvals/decide" -d '{"step_id":"gate","approved":true}'
expect_status "the assigned approver decides the pending approval" 200 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/executions/$EXEC_ID/approvals/decide" -d '{"step_id":"gate","approved":true,"comment":"smoke"}'
attempt=0
exec_done=""
while [ "$attempt" -lt 20 ]; do
    attempt=$((attempt + 1))
    curl -s -o /tmp/smoke-exec.json -H "$AUTH" "$APP/v0/executions/$EXEC_ID"
    if grep -q '"status":"completed"' /tmp/smoke-exec.json; then exec_done=yes; break; fi
    sleep 1
done
if [ -n "$exec_done" ] && grep -q '"steps":{"gate":{' /tmp/smoke-exec.json && grep -q '"status":"approved"' /tmp/smoke-exec.json; then
    pass "the approval execution completed on the app's DBOS executor"
else
    bad "the approval execution did not complete cleanly: $(head -c 300 /tmp/smoke-exec.json)"
fi

CANCEL_EXEC_ID="0192c0de-0000-7000-8001-$(printf '%012x' "$(date +%s)")"
expect_status "start the cancellation execution" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$APP/v0/executions" \
    -d "{\"name\":\"$DEF_NAME\",\"version\":1,\"execution_id\":\"$CANCEL_EXEC_ID\",\"input\":{\"smoke\":\"cancel\"}}"
sleep 1
expect_status "outsider cancels the execution" 403 -H "$OUT_AUTH" -X POST "$APP/v0/executions/$CANCEL_EXEC_ID/cancel"
expect_status "the owner cancels the execution" 202 -H "$AUTH" -X POST "$APP/v0/executions/$CANCEL_EXEC_ID/cancel"
attempt=0
exec_cancelled=""
while [ "$attempt" -lt 20 ]; do
    attempt=$((attempt + 1))
    curl -s -o /tmp/smoke-cancel.json -H "$AUTH" "$APP/v0/executions/$CANCEL_EXEC_ID"
    if grep -q '"status":"cancelled"' /tmp/smoke-cancel.json; then exec_cancelled=yes; break; fi
    sleep 1
done
if [ -n "$exec_cancelled" ]; then
    pass "the execution cancelled cleanly"
else
    bad "the execution did not reach cancelled: $(head -c 300 /tmp/smoke-cancel.json)"
fi

# 5c. Real Docker sandbox environment exercised ACROSS BOTH API replicas
# (app-api-1 and app-api-2): create on api-1, read + org-admin list +
# idempotent NATS exec + copy-out on api-2, streaming NDJSON exec (private
# worker HTTP) + copy-in on api-1, owner-gated denials on BOTH APIs,
# destroy on api-2, and fail-closed re-read on api-1. The exact
# container/network/volume names are printed for smoke.sh to prove zero
# host Docker residue.
API1="http://app-api-1:8960"
API2="http://app-api-2:8960"
ENV_ID="0192c0de-0000-7000-8002-$(printf '%012x' "$(date +%s)")"
expect_status "api-1 creates the smoke sandbox environment" 201 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/envs?env_id=$ENV_ID" \
    -d "{\"name\":\"smoke-$RUN_TAG\",\"owner\":\"$ADMIN_ID\",\"toolsets\":[\"shell\"]}"
ENV_CONTAINER=$(json_field /tmp/smoke-last-body primary_container)
ENV_NETWORK=$(sed -n 's/.*"network":{"name":"\([^"]*\)".*/\1/p' /tmp/smoke-last-body | head -n 1)
ENV_VOLUME=$(json_field /tmp/smoke-last-body workspace_volume)
if [ -n "$ENV_CONTAINER" ] && [ -n "$ENV_NETWORK" ] && [ -n "$ENV_VOLUME" ]; then
    pass "the sandbox environment record carries its container, network and volume"
else
    bad "the sandbox environment record misses its resource names"
fi
expect_status "api-2 reads the environment created on api-1 (Postgres StoreOwners)" 200 -H "$AUTH" "$API2/v0/envs/$ENV_ID"
expect_status "api-2 lists environments (org-admin worker HTTP exception)" 200 -H "$AUTH" "$API2/v0/envs"
if grep -q "$ENV_ID" /tmp/smoke-last-body; then
    pass "api-2's environment list includes the api-1 environment"
else
    bad "api-2's environment list missed $ENV_ID"
fi
expect_status "outsider reads on api-1" 403 -H "$OUT_AUTH" "$API1/v0/envs/$ENV_ID"
expect_status "outsider reads on api-2" 403 -H "$OUT_AUTH" "$API2/v0/envs/$ENV_ID"
expect_status "outsider execs on api-1" 403 -H "$OUT_AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/envs/$ENV_ID/exec" -d '{"cmd":["true"]}'
expect_status "outsider execs on api-2" 403 -H "$OUT_AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/envs/$ENV_ID/exec" -d '{"cmd":["true"]}'
expect_status "outsider destroys on api-1" 403 -H "$OUT_AUTH" -X DELETE "$API1/v0/envs/$ENV_ID"
expect_status "outsider destroys on api-2" 403 -H "$OUT_AUTH" -X DELETE "$API2/v0/envs/$ENV_ID"
expect_status "api-2 idempotent NATS exec" 200 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/envs/$ENV_ID/exec" \
    -d "{\"cmd\":[\"sh\",\"-c\",\"echo smoke-ok\"],\"command_id\":\"0192c0de-0000-7000-8003-$(printf '%012x' "$(date +%s)")\"}"
if grep -q 'smoke-ok' /tmp/smoke-last-body && grep -q '"type":"exit","code":0' /tmp/smoke-last-body; then
    pass "api-2's NATS exec returned stdout and exit code 0"
else
    bad "api-2's NATS exec output was unexpected: $(head -c 300 /tmp/smoke-last-body)"
fi
expect_status "api-1 streaming NDJSON exec (no command_id, forwarded to worker HTTP)" 200 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/envs/$ENV_ID/exec" \
    -d '{"cmd":["sh","-c","echo smoke-stream-ok"]}'
if grep -q 'smoke-stream-ok' /tmp/smoke-last-body && grep -q '"type":"exit","code":0' /tmp/smoke-last-body; then
    pass "api-1's streaming exec relayed the worker NDJSON stream"
else
    bad "api-1's streaming exec output was unexpected: $(head -c 300 /tmp/smoke-last-body)"
fi
expect_status "api-1 copies a file into the workspace" 200 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/envs/$ENV_ID/files" \
    -d '{"direction":"in","files":[{"path":"smoke.txt","content_base64":"c21va2UtYXJ0aWZhY3Q="}]}'
if grep -q '"copied":1' /tmp/smoke-last-body; then pass "the file copy wrote one file"; else bad "the file copy did not report copied:1"; fi
expect_status "api-2 reads the file back from the workspace" 200 -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/envs/$ENV_ID/files" -d '{"direction":"out","paths":["smoke.txt"]}'
if grep -q '"content_base64":"c21va2UtYXJ0aWZhY3Q="' /tmp/smoke-last-body; then
    pass "the cross-API workspace file round-trip preserved the exact bytes"
else
    bad "the workspace file round-trip mismatched: $(head -c 300 /tmp/smoke-last-body)"
fi
expect_status "api-2 destroys the smoke sandbox environment" 204 -H "$AUTH" -X DELETE "$API2/v0/envs/$ENV_ID"
expect_status "api-1 re-reads the destroyed environment (fail-closed unknown resolver)" 403 -H "$AUTH" "$API1/v0/envs/$ENV_ID"
if grep -q 'unknown to the attribute resolver' /tmp/smoke-last-body; then
    pass "the destroyed environment is gone from the resolver"
else
    bad "the destroyed environment read did not fail closed on the resolver"
fi

# 5d. The separately deployed harness validates the app's tokens against
# the app's IAM and enforces its session ownership/admin rules (an unknown
# session id denies 403 uniformly — no existence oracle, guard.rs).
expect_status "outsider reads a harness session" 403 -H "$OUT_AUTH" "$HARNESS/v0/sessions/0192c0de-0000-7000-8000-000000000000"
expect_status "the app's org-admin reaches the harness session resolver (403 unknown id)" 403 -H "$AUTH" "$HARNESS/v0/sessions/0192c0de-0000-7000-8000-000000000000"
if grep -q 'unknown to the attribute resolver' /tmp/smoke-last-body; then
    pass "the app's admin token passed the harness guard to the ownership resolver"
else
    bad "the harness read did not reach the ownership resolver: $(head -c 300 /tmp/smoke-last-body)"
fi

# 5e. Cleanup of the smoke-owned domain rows: disable the disposable
# outsider and archive the disposable project.
expect_status "disable the disposable outsider" 200 -H "$AUTH" -X POST "$APP/v0/principals/$OUTSIDER_ID/disable"
expect_status "archive the smoke project" 200 -H "$AUTH" -X POST "$APP/v0/projects/$PROJECT_ID/archive"

if [ -n "$ENV_CONTAINER" ] && [ -n "$ENV_NETWORK" ] && [ -n "$ENV_VOLUME" ]; then
    echo "SMOKE_ENV_RESOURCES $ENV_CONTAINER $ENV_NETWORK $ENV_VOLUME"
fi

if [ "$failures" -gt 0 ]; then
    echo "the HTTP/audit proofs FAILED ($failures)"
    exit 1
fi
echo "all HTTP/audit proofs passed"
