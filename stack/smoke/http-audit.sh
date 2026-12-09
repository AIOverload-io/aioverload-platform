#!/bin/sh
# The guarded-HTTP, token and audit proofs of the standalone stack
# (ADR-0032 M1b), run as a one-shot on the private network:
#
# 1. every daemon's guarded face answers 401 without a token (and each 401
#    is an audited guard decision);
# 2. the bootstrap-minted service tokens are VALID (a 403, not a 401, on
#    iam's org-admin route) and NONE of the four machines is an org-admin
#    (the least-privilege proof); a garbage token is a 401;
# 3. the two committed workflow definitions are published and listed
#    through the guarded workflows API;
# 4. iam's audit trail carries a denied decision from every daemon — the
#    per-service audit publish proof, end to end over the authenticated
#    bus (the connector's comes from the forged command of nats-acl.sh).
#
# Secrets (the admin password, the service tokens) are read from the
# mounted secrets and never printed.
set -eu

failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

expect_401() {
    desc="$1"; url="$2"
    code=$(curl -s -o /dev/null -w '%{http_code}' "$url")
    if [ "$code" = "401" ]; then pass "$desc -> 401"; else bad "$desc -> $code (want 401)"; fi
}

# 1. the guarded faces deny the anonymous caller (declared GET routes, so
# the answer is the authentication 401, not the undeclared-route 403).
expect_401 "iam" "http://iam:8080/v0/principals"
expect_401 "sandbox" "http://sandbox:8900/v0/envs"
expect_401 "harness" "http://harness:8910/v0/sessions/0192c0de-0000-7000-8000-000000000000"
expect_401 "launcher" "http://launcher:8950/v0/agents/0192c0de-0000-7000-8000-000000000000"
expect_401 "workflows" "http://workflows:8903/v0/executions"
expect_401 "workitems" "http://workitems:8905/v0/items/0192c0de-0000-7000-8000-000000000000"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://github-connector:8904/webhooks/github")
if [ "$code" = "401" ]; then pass "github-connector webhook (unsigned) -> 401"; else bad "github-connector webhook -> $code (want 401)"; fi

# 2. the minted service tokens verify and are not org-admin.
token_of() {
    grep "^$2=" "/secrets/env/$1" | cut -d= -f2-
}
expect_token_not_admin() {
    desc="$1"; token="$2"
    code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "http://iam:8080/v0/principals")
    if [ "$code" = "403" ]; then pass "$desc: the token verifies and is not an org-admin (403)"; else bad "$desc -> $code (want 403 — 401 means the token is invalid, 200 means org-admin)"; fi
}
expect_token_not_admin "workitems-service" "$(token_of workitems-service.token.env WORKITEMS_IAM__SERVICE_TOKEN)"
expect_token_not_admin "workflows-service" "$(token_of workflows-service.token.env WORKFLOWS_IAM__SERVICE_TOKEN)"
expect_token_not_admin "github-connector" "$(token_of github-connector-service.token.env GITHUB_CONNECTOR_IAM__SERVICE_TOKEN)"
expect_token_not_admin "launcher-service" "$(token_of launcher-service.token.env LAUNCHER_SANDBOX__SERVICE_TOKEN)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer v4.public.garbage" "http://iam:8080/v0/principals")
if [ "$code" = "401" ]; then pass "a garbage token -> 401"; else bad "a garbage token -> $code (want 401)"; fi

# The admin token, for the definitions and audit reads. The one-field
# extraction rides the fixed exchange response shape. The login name rides
# a file so a rotated local admin keeps working (default `admin`).
ADMIN_PASSWORD=$(cat /secrets/bootstrap/admin-password)
ADMIN_USERNAME=$(cat /secrets/bootstrap/admin-username 2>/dev/null || echo admin)
ADMIN_EXCHANGE=$(curl -s -X POST "http://iam:8080/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}")
ADMIN_TOKEN=$(echo "$ADMIN_EXCHANGE" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
ADMIN_ID=$(echo "$ADMIN_EXCHANGE" | sed -n 's/.*"principal_id":"\([^"]*\)".*/\1/p')
if [ -n "$ADMIN_TOKEN" ]; then pass "the admin exchange"; else bad "the admin exchange returned no token"; fi

# 2b. the day-one admin holds the delegation scopes (the bootstrap's
# admin_scopes grant): iam's strict-subset rule refuses a delegation from a
# principal holding no scopes, so without this grant the human's
# assign-to-agent journey cannot start (M1-live).
ADMIN_DETAIL=$(aioverload-iam-cli --server-url http://iam:8080 --token "$ADMIN_TOKEN" principals-get "$ADMIN_ID")
if echo "$ADMIN_DETAIL" | grep -q '"events.agent"'; then pass "the admin holds events.agent (the delegation scopes grant)"; else bad "the admin misses the events.agent scope"; fi
if echo "$ADMIN_DETAIL" | grep -q '"events.run"'; then pass "the admin holds events.run (the delegation scopes grant)"; else bad "the admin misses the events.run scope"; fi

# 3. the two committed definitions are published.
DEFS=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "http://workflows:8903/v0/definitions")
if echo "$DEFS" | grep -q '"story-refinement"'; then pass "story-refinement is published"; else bad "story-refinement is missing"; fi
if echo "$DEFS" | grep -q '"story-implementation"'; then pass "story-implementation is published"; else bad "story-implementation is missing"; fi

# 4. the audit trail carries a deny from every daemon (the probes above and
# the forged command produced them); the bus relay is asynchronous, so the
# read retries briefly.
attempt=0
while [ "$attempt" -lt 15 ]; do
    attempt=$((attempt + 1))
    AUDIT=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "http://iam:8080/v0/audit?kind=deny&limit=500")
    missing=""
    for source in sandbox-service harness-service launcher-service workflows-service workitems-service github-connector; do
        if ! echo "$AUDIT" | grep -q "\"$source\""; then missing="$missing $source"; fi
    done
    if [ -z "$missing" ]; then break; fi
    sleep 1
done
for source in sandbox-service harness-service launcher-service workflows-service workitems-service github-connector; do
    if echo "$AUDIT" | grep -q "\"$source\""; then pass "the audit trail carries a deny from $source"; else bad "no audit event from $source"; fi
done
if echo "$AUDIT" | grep -q '"iam-service"'; then pass "the audit trail carries iam's own decisions"; else bad "no audit event from iam-service"; fi

if [ "$failures" -gt 0 ]; then
    echo "the HTTP/audit proofs FAILED ($failures)"
    exit 1
fi
echo "all HTTP/audit proofs passed"
