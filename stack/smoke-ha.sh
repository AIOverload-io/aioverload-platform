#!/usr/bin/env bash
# The M3 Compose HA failover drill (ADR-0038/ADR-0039). Run after up.sh and
# smoke.sh; safe to re-run. Kills REAL containers (never in-process toggles)
# and proves, against the live two-API + two-worker stack:
#
#   1. scheduled jobs complete once across both workers (attempts = 1 on
#      every completed tick, new buckets keep completing on the survivor);
#   2. an outbox row claimed by a dead owner is taken over, published with
#      its SAME deterministic event id (Nats-Msg-Id), and a simulated crash
#      after JetStream's ack but before the mark republishes the same id
#      with ZERO duplicate message in LAUNCHER_EVENTS;
#   3. killing the worker that owns a REAL bounded active `ha-drill` run
#      mid-turn (plus a PENDING DBOS timer workflow) does NOT steal the live
#      run before lease expiry; after the 30s lease expires the peer adopts
#      it (fencing_epoch + 1), destroys the environment once (zero Docker
#      container/network/volume residue), records exactly ONE terminal
#      `run.v0.completed`, and DBOS dead-executor recovery drives the timer
#      workflow to `completed`; restarting the killed worker duplicates
#      nothing;
#   4. SSE output is read across BOTH APIs without sticky sessions: head
#      from app-api-1, resume `after_seq` on app-api-2 through failover to
#      terminal close with gap-free seq order; then a full healthy run
#      streams `scripted-step-1` / `scripted-step-2` and closes `succeeded`
#      with a full replay on the other API;
#   5. killing app-api-1 leaves the gateway, Portal, guarded reads and
#      guarded sandbox/workflow commands served by app-api-2 + app-worker-2,
#      and restarting app-api-1 restores both replicas;
#   6. every drill-owned outbox probe and sandbox resource is cleaned up,
#      and all nine permanent containers end healthy.
set -euo pipefail

export MSYS_NO_PATHCONV=1
export COMPOSE_PROGRESS=quiet
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        export STACK_UID="${STACK_UID:-10001}"
        export STACK_GID="${STACK_GID:-10001}"
        CURL_DEVNULL="NUL"
        ;;
    *)
        export STACK_UID="${STACK_UID:-$(id -u)}"
        export STACK_GID="${STACK_GID:-$(id -g)}"
        CURL_DEVNULL="/dev/null"
        ;;
esac

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$STACK_DIR"
COMPOSE=(docker compose -f compose.yml)
GW="http://127.0.0.1:8080"
API1="http://app-api-1:8960"
API2="http://app-api-2:8960"
CURL_SVC="app-api-1"
RUN_TAG="$(date +%s)-$$"
TMP_DIR="$(mktemp -d)"
KILLED_WORKER=""
PAUSED_WORKER=""

pass() { echo "ok: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

psql_db() {
    local db="$1" sql="$2"
    "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -Atc "$sql"
}

new_uuid() { psql_db postgres 'SELECT gen_random_uuid()'; }

json_field() {
    sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" "$1" | head -n 1
}

# Private-network curl from a surviving API container (stdout is captured
# on the host; -o /dev/null always refers to the container's null device).
net_curl() {
    "${COMPOSE[@]}" exec -T "$CURL_SVC" curl -s "$@"
}

net_status() {
    net_curl -o /dev/null -w '%{http_code}' "$@"
}

wait_all_healthy() {
    local svc
    for svc in postgres nats seaweedfs app-api-1 app-api-2 app-worker-1 app-worker-2 harness gateway; do
        "${COMPOSE[@]}" up -d --wait "$svc" >/dev/null 2>&1
    done
}

# Safety net: a failed drill must never leave a killed/paused replica down,
# and always removes the host temp files.
cleanup_on_exit() {
    local rc=$?
    if [ -n "$PAUSED_WORKER" ]; then
        docker unpause "$PAUSED_WORKER" >/dev/null 2>&1 || true
    fi
    if [ -n "$KILLED_WORKER" ]; then
        "${COMPOSE[@]}" up -d --force-recreate --wait "$KILLED_WORKER" >/dev/null 2>&1 || true
    fi
    "${COMPOSE[@]}" up -d --force-recreate --wait app-api-1 >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
    exit "$rc"
}
trap cleanup_on_exit EXIT

echo "== 0. preflight: nine healthy containers, admin token =="
wait_all_healthy
for svc in app-api-1 app-api-2 app-worker-1 app-worker-2; do
    cid="$("${COMPOSE[@]}" ps -q "$svc")"
    [ "$(docker inspect --format '{{.State.Health.Status}}' "$cid")" = "healthy" ] \
        || fail "$svc is not healthy"
done
pass "all nine permanent containers are healthy"

ADMIN_PASSWORD="$(cat secrets/bootstrap/admin-password)"
ADMIN_USERNAME="$(cat secrets/bootstrap/admin-username 2>/dev/null || echo admin)"
net_curl -X POST "$API1/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$ADMIN_PASSWORD\"}" > "$TMP_DIR/admin.json"
ADMIN_TOKEN="$(json_field "$TMP_DIR/admin.json" token)"
ADMIN_ID="$(json_field "$TMP_DIR/admin.json" principal_id)"
[ -n "$ADMIN_TOKEN" ] && [ -n "$ADMIN_ID" ] || fail "admin exchange failed"
AUTH="Authorization: Bearer $ADMIN_TOKEN"
pass "admin token acquired"

nats_launcher_info() {
    local pw
    pw="$(grep '^LAUNCHER_EVENTS__NATS_PASSWORD=' secrets/env/app.env | cut -d= -f2-)"
    "${COMPOSE[@]}" run --rm --entrypoint nats smoke-nats \
        --server nats://nats:4222 --user launcher --password "$pw" \
        stream info LAUNCHER_EVENTS --json 2>/dev/null \
        | tr -d ' \r\n' | sed -n 's/.*"state":{"messages":\([0-9][0-9]*\).*/\1/p'
}

wait_published() {
    local id="$1" n=0
    while [ "$n" -lt 20 ]; do
        if [ "$(psql_db launcher "SELECT count(*) FROM launcher_outbox WHERE id = '$id' AND published_at IS NOT NULL")" = "1" ]; then
            return 0
        fi
        n=$((n + 1)); sleep 1
    done
    return 1
}

echo "== 1. scheduled ticks complete once across both workers =="
LIVE_REPLICAS="$(psql_db launcher "SELECT count(*) FROM launcher_replicas WHERE lease_until > now() AND replica_id IN ('worker-1', 'worker-2')")"
[ "$LIVE_REPLICAS" = "2" ] || fail "expected 2 live launcher_replicas, got $LIVE_REPLICAS"
LIVE_EXECUTORS="$(psql_db workflows "SELECT count(DISTINCT executor_id) FROM dbos_executor_leases WHERE lease_until > now() AND executor_id IN ('worker-1', 'worker-2')")"
[ "$LIVE_EXECUTORS" = "2" ] || fail "expected 2 distinct live DBOS executor ids, got $LIVE_EXECUTORS"
for dbos_app in aioverload-app aioverload-workflows; do
    per_app="$(psql_db workflows "SELECT count(*) FROM dbos_executor_leases WHERE app_name = '$dbos_app' AND lease_until > now() AND executor_id IN ('worker-1', 'worker-2')")"
    [ "$per_app" = "2" ] || fail "expected both workers to hold live $dbos_app executor leases, got $per_app"
done
pass "worker-1 and worker-2 hold distinct live replica + DBOS executor leases"

for pair in "workitems:workitems_scheduled_ticks" "launcher:launcher_scheduled_ticks" "sandbox:sandbox_scheduled_ticks"; do
    db="${pair%%:*}"; tbl="${pair#*:}"
    dupes="$(psql_db "$db" "SELECT count(*) FROM $tbl WHERE completed_at IS NOT NULL AND attempts <> 1")"
    [ "$dupes" = "0" ] || fail "$tbl has $dupes completed ticks with attempts <> 1"
done
LAUNCHER_TICK_OWNERS="$(psql_db launcher "SELECT count(DISTINCT split_part(owner_replica_id, '/', 1)) FROM launcher_scheduled_ticks WHERE completed_at IS NOT NULL AND owner_replica_id LIKE 'worker-%'")"
[ "$LAUNCHER_TICK_OWNERS" = "2" ] || fail "expected both worker-1 and worker-2 to win single-executor ticks, saw $LAUNCHER_TICK_OWNERS"
pass "every completed scheduled tick ran with attempts = 1 (both workers won launcher ticks)"
WORKITEMS_TICKS_BEFORE="$(psql_db workitems "SELECT count(*) FROM workitems_scheduled_ticks WHERE completed_at IS NOT NULL")"
[ "$WORKITEMS_TICKS_BEFORE" -ge 1 ] || fail "no completed workitems.reconcile tick yet"

echo "== 2. outbox takeover + same-id redelivery deduplication =="
OUTBOX_ID="$(new_uuid)"
OUTBOX_CLAIM="$(new_uuid)"
DRILL_RUN_UUID="$(new_uuid)"
MSG_BEFORE="$(nats_launcher_info)"
[ -n "$MSG_BEFORE" ] || fail "could not read LAUNCHER_EVENTS message count"
ENVELOPE="{\"id\":\"$OUTBOX_ID\",\"source\":\"ha-drill\",\"timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"schema_version\":0,\"payload\":{\"run_id\":\"$DRILL_RUN_UUID\",\"outcome\":\"failed\",\"metadata\":{\"drill\":\"outbox-takeover\"}}}"
psql_db launcher "INSERT INTO launcher_outbox (id, subject, envelope, owner_replica_id, claim_id, lease_until, attempts)
VALUES ('$OUTBOX_ID', 'run.v0.completed', '$ENVELOPE'::jsonb, 'launcher-service/dead-owner', '$OUTBOX_CLAIM', now() - interval '1 second', 1)" >/dev/null
wait_published "$OUTBOX_ID" || fail "the peer relay did not take over the expired outbox claim"
MSG_AFTER="$(nats_launcher_info)"
[ "$MSG_AFTER" = "$((MSG_BEFORE + 1))" ] || fail "expected $((MSG_BEFORE + 1)) messages after takeover, got $MSG_AFTER"
pass "an expired-claim outbox row was taken over and published once ($OUTBOX_ID)"

# Simulate a crash AFTER the JetStream PublishAck but BEFORE the mark:
# clearing published_at forces a republication of the SAME event id; the
# 15-minute JetStream duplicate window must suppress a second copy.
psql_db launcher "UPDATE launcher_outbox SET published_at = NULL, owner_replica_id = 'launcher-service/crashed-after-ack', claim_id = '$OUTBOX_CLAIM', lease_until = now() - interval '1 second' WHERE id = '$OUTBOX_ID'" >/dev/null
wait_published "$OUTBOX_ID" || fail "the relay did not republish the unmarked row"
MSG_FINAL="$(nats_launcher_info)"
[ "$MSG_FINAL" = "$MSG_AFTER" ] || fail "same-id republication duplicated the stream message ($MSG_AFTER -> $MSG_FINAL)"
ATTEMPTS="$(psql_db launcher "SELECT attempts FROM launcher_outbox WHERE id = '$OUTBOX_ID'")"
[ "$ATTEMPTS" -ge 3 ] || fail "expected attempts >= 3 across takeover + redelivery, got $ATTEMPTS"
psql_db launcher "DELETE FROM launcher_outbox WHERE id = '$OUTBOX_ID'" >/dev/null
pass "crash-after-ack republication kept the same Nats-Msg-Id with exactly one stream message (attempts=$ATTEMPTS)"

echo "== 3. real bounded active run + DBOS timer workflow: kill the owning worker =="
# A 35s timer workflow stays PENDING across the worker kill and must be
# recovered by the peer's dead-executor sweep.
WF_DEF="ha-timer-$RUN_TAG"
WF_EXEC_ID="$(new_uuid)"
[ "$(net_status -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/definitions" \
    -d "{\"definition\":{\"name\":\"$WF_DEF\",\"version\":1,\"steps\":[{\"id\":\"pause\",\"kind\":\"wait\",\"timeout_secs\":90,\"wait\":{\"type\":\"timer\",\"duration_secs\":35}}]}}")" = "201" ] \
    || fail "publishing $WF_DEF failed"

RUN_ID="$(new_uuid)"
net_curl -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/agents" \
    -d "{\"harness\":\"ours\",\"profile\":\"ha-drill\",\"prompt\":\"bounded HA drill\",\"run_id\":\"$RUN_ID\"}" > "$TMP_DIR/run.json" \
    || fail "launching the bounded run failed"
grep -q '"id":"' "$TMP_DIR/run.json" || fail "launching the bounded run failed: $(cat "$TMP_DIR/run.json")"

n=0
while [ "$n" -lt 30 ]; do
    net_curl -H "$AUTH" "$API1/v0/agents/$RUN_ID" > "$TMP_DIR/run.json"
    if grep -q '"status":"running"' "$TMP_DIR/run.json" && grep -q '"session_id":"' "$TMP_DIR/run.json"; then
        break
    fi
    n=$((n + 1)); sleep 1
done
grep -q '"status":"running"' "$TMP_DIR/run.json" || fail "the bounded run never reached running: $(cat "$TMP_DIR/run.json")"
ENV_ID="$(json_field "$TMP_DIR/run.json" env_id)"
OWNER="$(psql_db launcher "SELECT owner_replica_id FROM runs WHERE id = '$RUN_ID'")"
EPOCH_BEFORE="$(psql_db launcher "SELECT fencing_epoch FROM runs WHERE id = '$RUN_ID'")"
PEER="worker-2"; [ "$OWNER" = "worker-2" ] && PEER="worker-1"

# Start the timer workflow while $PEER is briefly paused so the shared
# WORKFLOWS_CMD queue group deterministically places it on $OWNER too —
# one real kill then exercises BOTH launcher adoption and DBOS recovery.
PAUSED_WORKER="$("${COMPOSE[@]}" ps -q "app-$PEER")"
docker pause "$PAUSED_WORKER" >/dev/null
[ "$(net_status -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/executions" \
    -d "{\"name\":\"$WF_DEF\",\"version\":1,\"execution_id\":\"$WF_EXEC_ID\",\"input\":{\"drill\":\"dbos-recovery\"}}")" = "201" ] \
    || fail "starting $WF_EXEC_ID failed"
docker unpause "$PAUSED_WORKER" >/dev/null
PAUSED_WORKER=""
WF_OWNER="$(psql_db workflows "SELECT executor_id FROM dbos.workflow_status WHERE workflow_uuid = '$WF_EXEC_ID'")"
[ "$OWNER" = "worker-1" ] || [ "$OWNER" = "worker-2" ] || fail "unexpected run owner '$OWNER'"
[ "$WF_OWNER" = "$OWNER" ] || fail "expected the workflow on $OWNER, got '$WF_OWNER'"
pass "run $RUN_ID (env $ENV_ID) and DBOS workflow $WF_EXEC_ID are active on $OWNER (epoch $EPOCH_BEFORE)"

# 3a. SSE head from app-api-1 while the turn is live (seq 1..2, then close).
net_curl -N --max-time 15 "$API1/v0/agents/$RUN_ID/output" \
    -H "$AUTH" | head -n 4 > "$TMP_DIR/sse-head.txt" || true
HEAD_SEQS="$(sed -n 's/^{"seq":\([0-9][0-9]*\),.*/\1/p' "$TMP_DIR/sse-head.txt" | tr '\n' ' ')"
[ "$HEAD_SEQS" = "1 2 " ] || fail "expected SSE head seqs '1 2 ', got '$HEAD_SEQS'"
LAST_HEAD_SEQ=2
pass "app-api-1 streamed live SSE head seq 1..2 (tool call started, no sticky session)"

# 3b. Kill the owning worker for real (SIGKILL), with auto-restart disabled
# so the dead node stays down past its 30s lease and the PEER must adopt.
KILLED_WORKER="app-$OWNER"
KILLED_CID="$("${COMPOSE[@]}" ps -q "$KILLED_WORKER")"
docker update --restart=no "$KILLED_CID" >/dev/null
docker kill "$KILLED_CID" >/dev/null
pass "killed $KILLED_WORKER mid-turn (auto-restart disabled for peer takeover)"

# No live run may be stolen before its 30s lease expires.
IMMEDIATE_STATUS="$(psql_db launcher "SELECT status || '|' || owner_replica_id FROM runs WHERE id = '$RUN_ID'")"
[ "$IMMEDIATE_STATUS" = "running|$OWNER" ] || fail "a live run was stolen or closed before lease expiry: $IMMEDIATE_STATUS"
pass "immediately after the kill the run is still running|$OWNER (no premature steal)"

# 3c. Resume SSE on the OTHER API while the survivor adopts the run.
OTHER_API="$API2"; [ "$CURL_SVC" = "app-api-2" ] && OTHER_API="$API1"
net_curl -N --max-time 75 "$OTHER_API/v0/agents/$RUN_ID/output?after_seq=$LAST_HEAD_SEQ" \
    -H "$AUTH" -H "Last-Event-ID: $LAST_HEAD_SEQ" > "$TMP_DIR/sse-tail.txt" || true

n=0
while [ "$n" -lt 60 ]; do
    NEW_OWNER="$(psql_db launcher "SELECT owner_replica_id FROM runs WHERE id = '$RUN_ID'")"
    RUN_STATUS="$(psql_db launcher "SELECT status FROM runs WHERE id = '$RUN_ID'")"
    if [ "$NEW_OWNER" = "$PEER" ] && [ "$RUN_STATUS" != "running" ] && [ "$RUN_STATUS" != "launching" ] && [ "$RUN_STATUS" != "stopping" ]; then
        break
    fi
    n=$((n + 1)); sleep 1
done
EPOCH_AFTER="$(psql_db launcher "SELECT fencing_epoch FROM runs WHERE id = '$RUN_ID'")"
NEW_OWNER="$(psql_db launcher "SELECT owner_replica_id FROM runs WHERE id = '$RUN_ID'")"
ENV_DESTROYED="$(psql_db launcher "SELECT env_destroyed FROM runs WHERE id = '$RUN_ID'")"
[ "$NEW_OWNER" = "$PEER" ] || fail "the peer $PEER did not adopt the expired run (owner=$NEW_OWNER)"
[ "$EPOCH_AFTER" = "$((EPOCH_BEFORE + 1))" ] || fail "fencing_epoch did not bump ($EPOCH_BEFORE -> $EPOCH_AFTER)"
[ "$ENV_DESTROYED" = "t" ] || fail "the adopted run's environment was not confirmed destroyed"
FINISHED_AT_1="$(psql_db launcher "SELECT finished_at FROM runs WHERE id = '$RUN_ID'")"
TOTAL_COMPLETED_ROWS="$(psql_db launcher "SELECT count(*) FROM launcher_outbox WHERE subject = 'run.v0.completed' AND envelope->'payload'->>'run_id' = '$RUN_ID'")"
[ "$TOTAL_COMPLETED_ROWS" = "1" ] || fail "expected exactly 1 run.v0.completed outbox row, got $TOTAL_COMPLETED_ROWS"
n=0
while [ "$n" -lt 15 ]; do
    COMPLETED_ROWS="$(psql_db launcher "SELECT count(*) FROM launcher_outbox WHERE subject = 'run.v0.completed' AND envelope->'payload'->>'run_id' = '$RUN_ID' AND published_at IS NOT NULL")"
    [ "$COMPLETED_ROWS" = "1" ] && break
    n=$((n + 1)); sleep 1
done
[ "$COMPLETED_ROWS" = "1" ] || fail "the surviving worker did not relay the terminal run.v0.completed"
pass "peer $PEER adopted after lease expiry (epoch $EPOCH_BEFORE -> $EPOCH_AFTER), destroyed the env once and published ONE terminal event"

# Zero Docker residue for the adopted environment.
HEX="${ENV_ID//-/}"
[ -z "$(docker ps -a --filter "label=io.aioverload.env=$ENV_ID" --format '{{.ID}}')" ] || fail "sandbox container survived adoption"
[ -z "$(docker network ls --filter "name=aioverload-net-$HEX" --format '{{.ID}}')" ] || fail "sandbox network survived adoption"
[ -z "$(docker volume ls --filter "name=aioverload-ws-$HEX" --format '{{.Name}}')" ] || fail "sandbox volume survived adoption"
pass "zero Docker container/network/volume residue after failover cleanup"

# Gap-free SSE seq order across the API switch and failover close.
ALL_SEQS="$(cat "$TMP_DIR/sse-head.txt" "$TMP_DIR/sse-tail.txt" | sed -n 's/^{"seq":\([0-9][0-9]*\),.*/\1/p')"
EXPECTED_SEQS="$(seq 1 "$(echo "$ALL_SEQS" | wc -l | tr -d ' ')" | tr '\n' ' ' | sed 's/ $//')"
GOT_SEQS="$(echo "$ALL_SEQS" | tr '\n' ' ' | sed 's/ $//')"
[ -n "$GOT_SEQS" ] && [ "$GOT_SEQS" = "$EXPECTED_SEQS" ] \
    || fail "SSE seq gap/duplicate across failover: got '$GOT_SEQS' want '$EXPECTED_SEQS'"
pass "SSE across app-api-1 -> app-api-2 closed at terminal state with gap-free seqs 1..$(echo "$ALL_SEQS" | wc -l | tr -d ' ')"

# 3d. DBOS dead-executor recovery completed the 35s timer workflow.
n=0
while [ "$n" -lt 75 ]; do
    net_curl -H "$AUTH" "$API2/v0/executions/$WF_EXEC_ID" > "$TMP_DIR/wfexec.json"
    if grep -q '"status":"completed"' "$TMP_DIR/wfexec.json"; then break; fi
    n=$((n + 1)); sleep 1
done
grep -q '"status":"completed"' "$TMP_DIR/wfexec.json" \
    || fail "DBOS timer workflow was not recovered to completed: $(cat "$TMP_DIR/wfexec.json")"
pass "surviving worker's DBOS recovery re-enqueued and completed the dead executor's workflow"

# 3e. Scheduled ticks still complete once on the survivor while the peer is down.
SURVIVOR_TICKS_BEFORE="$(psql_db launcher "SELECT count(*) FROM launcher_scheduled_ticks WHERE completed_at IS NOT NULL AND owner_replica_id LIKE '$PEER/%'")"
sleep 16
SURVIVOR_TICKS_AFTER="$(psql_db launcher "SELECT count(*) FROM launcher_scheduled_ticks WHERE completed_at IS NOT NULL AND attempts = 1 AND owner_replica_id LIKE '$PEER/%'")"
[ "$SURVIVOR_TICKS_AFTER" -gt "$SURVIVOR_TICKS_BEFORE" ] || fail "the surviving worker completed no new single-executor ticks"
BAD_TICKS="$(psql_db launcher "SELECT count(*) FROM launcher_scheduled_ticks WHERE completed_at IS NOT NULL AND attempts <> 1")"
[ "$BAD_TICKS" = "0" ] || fail "a tick completed more than once during failover"
pass "scheduled ticks kept completing once on $PEER ($SURVIVOR_TICKS_BEFORE -> $SURVIVOR_TICKS_AFTER)"

# 3f. Restart the killed worker: boot reconciliation must duplicate nothing.
"${COMPOSE[@]}" up -d --force-recreate --wait "$KILLED_WORKER" >/dev/null 2>&1
KILLED_WORKER=""
sleep 3
COMPLETED_ROWS_AFTER="$(psql_db launcher "SELECT count(*) FROM launcher_outbox WHERE subject = 'run.v0.completed' AND envelope->'payload'->>'run_id' = '$RUN_ID'")"
FINISHED_AT_2="$(psql_db launcher "SELECT finished_at FROM runs WHERE id = '$RUN_ID'")"
[ "$COMPLETED_ROWS_AFTER" = "1" ] || fail "restarted worker duplicated run.v0.completed"
[ "$FINISHED_AT_2" = "$FINISHED_AT_1" ] || fail "restarted worker rewrote the terminal run"
pass "restarted $OWNER reclaimed its replica id and duplicated neither cleanup nor terminal fact"

echo "== 4. full healthy bounded run: live SSE across both APIs to succeeded =="
HEALTHY_RUN="$(new_uuid)"
net_curl -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API1/v0/agents" \
    -d "{\"harness\":\"ours\",\"profile\":\"ha-drill\",\"prompt\":\"healthy dual-API SSE drill\",\"run_id\":\"$HEALTHY_RUN\"}" > "$TMP_DIR/healthy.json" \
    || fail "launching the healthy run failed"
grep -q '"id":"' "$TMP_DIR/healthy.json" || fail "launching the healthy run failed: $(cat "$TMP_DIR/healthy.json")"
n=0
while [ "$n" -lt 30 ]; do
    net_curl -H "$AUTH" "$API2/v0/agents/$HEALTHY_RUN" > "$TMP_DIR/healthy.json"
    grep -q '"status":"running"' "$TMP_DIR/healthy.json" && break
    n=$((n + 1)); sleep 1
done
grep -q '"status":"running"' "$TMP_DIR/healthy.json" || fail "healthy run never reached running"
HEALTHY_ENV="$(json_field "$TMP_DIR/healthy.json" env_id)"
HEALTHY_HEX="${HEALTHY_ENV//-/}"

net_curl -N --max-time 15 "$API2/v0/agents/$HEALTHY_RUN/output" -H "$AUTH" \
    | head -n 4 > "$TMP_DIR/ok-head.txt" || true
net_curl -N --max-time 60 "$API1/v0/agents/$HEALTHY_RUN/output?after_seq=2" -H "$AUTH" \
    -H 'Last-Event-ID: 2' > "$TMP_DIR/ok-tail.txt" || true
OK_SEQS="$(cat "$TMP_DIR/ok-head.txt" "$TMP_DIR/ok-tail.txt" | sed -n 's/^{"seq":\([0-9][0-9]*\),.*/\1/p')"
OK_GOT="$(echo "$OK_SEQS" | tr '\n' ' ' | sed 's/ $//')"
OK_WANT="$(seq 1 "$(echo "$OK_SEQS" | wc -l | tr -d ' ')" | tr '\n' ' ' | sed 's/ $//')"
[ -n "$OK_GOT" ] && [ "$OK_GOT" = "$OK_WANT" ] || fail "healthy SSE seq mismatch: '$OK_GOT' vs '$OK_WANT'"
grep -q 'scripted-step-1' "$TMP_DIR/ok-tail.txt" || fail "missing scripted-step-1 in the tool result"
grep -q 'scripted-step-2' "$TMP_DIR/ok-tail.txt" || fail "missing scripted-step-2 in the tool result"
grep -q 'scripted turn completed' "$TMP_DIR/ok-tail.txt" || fail "missing the final scripted agent message"
net_curl -H "$AUTH" "$API1/v0/agents/$HEALTHY_RUN" > "$TMP_DIR/healthy.json"
grep -q '"status":"succeeded"' "$TMP_DIR/healthy.json" || fail "healthy run did not succeed: $(cat "$TMP_DIR/healthy.json")"
[ -z "$(docker ps -a --filter "label=io.aioverload.env=$HEALTHY_ENV" --format '{{.ID}}')" ] || fail "healthy run container survived"
[ -z "$(docker network ls --filter "name=aioverload-net-$HEALTHY_HEX" --format '{{.ID}}')" ] || fail "healthy run network survived"
[ -z "$(docker volume ls --filter "name=aioverload-ws-$HEALTHY_HEX" --format '{{.Name}}')" ] || fail "healthy run volume survived"
# Full post-terminal replay from the other API closes immediately.
net_curl -N --max-time 10 "$API2/v0/agents/$HEALTHY_RUN/output" -H "$AUTH" > "$TMP_DIR/ok-replay.txt" || true
REPLAY_SEQS="$(sed -n 's/^{"seq":\([0-9][0-9]*\),.*/\1/p' "$TMP_DIR/ok-replay.txt" | tr '\n' ' ' | sed 's/ $//')"
[ "$REPLAY_SEQS" = "$OK_GOT" ] || fail "post-terminal replay mismatch: '$REPLAY_SEQS' vs '$OK_GOT'"
pass "healthy run streamed gap-free seqs $OK_GOT across both APIs, closed succeeded, left zero Docker residue, and replays identically"

echo "== 5. kill app-api-1: the gateway + app-api-2 keep serving reads and guarded commands =="
API1_CID="$("${COMPOSE[@]}" ps -q app-api-1)"
docker update --restart=no "$API1_CID" >/dev/null
docker kill "$API1_CID" >/dev/null
CURL_SVC="app-api-2"
# Poll through the gateway right across the kill (active/passive health
# check + connection retry must prevent user-visible 502s).
n=0
while [ "$n" -lt 15 ]; do
    code="$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -H "$AUTH" "$GW/v0/projects")"
    [ "$code" = "200" ] || fail "gateway read failed while app-api-1 is down: $code"
    n=$((n + 1)); sleep 1
done
pass "15 consecutive gateway reads over 15s with app-api-1 killed -> all 200"
code="$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/")"
[ "$code" = "200" ] || fail "Portal via gateway with app-api-1 down -> $code"
code="$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' "$GW/v0/projects")"
[ "$code" = "401" ] || fail "anonymous guard via gateway with app-api-1 down -> $code (want 401)"
pass "Portal and anonymous 401 guard stay intact through the gateway on app-api-2"

# A real guarded sandbox command through app-api-2 -> SANDBOX_CMD -> worker.
DRILL_ENV="$(new_uuid)"
[ "$(net_status -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/envs?env_id=$DRILL_ENV" \
    -d "{\"name\":\"ha-api-failover-$RUN_TAG\",\"owner\":\"$ADMIN_ID\",\"toolsets\":[\"shell\"]}")" = "201" ] \
    || fail "api-2 sandbox create failed while api-1 is down"
net_curl -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/envs/$DRILL_ENV/exec" \
    -d "{\"cmd\":[\"sh\",\"-c\",\"echo api-failover-ok\"],\"command_id\":\"$(new_uuid)\"}" > "$TMP_DIR/drill-exec.json"
grep -q 'api-failover-ok' "$TMP_DIR/drill-exec.json" || fail "api-2 sandbox exec missed stdout: $(cat "$TMP_DIR/drill-exec.json")"
[ "$(net_status -H "$AUTH" -X DELETE "$API2/v0/envs/$DRILL_ENV")" = "204" ] \
    || fail "api-2 sandbox destroy failed while api-1 is down"
pass "guarded sandbox create/exec/destroy via app-api-2 + workers succeeded while app-api-1 was down"

# Outsider human role check against app-api-2 while app-api-1 is down.
OUTSIDER_NAME="ha-outsider-$RUN_TAG"
OUTSIDER_PASS="ha-$(new_uuid)"
net_curl -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$API2/v0/principals" \
    -d "{\"kind\":\"human\",\"name\":\"$OUTSIDER_NAME\",\"password\":\"$OUTSIDER_PASS\"}" > "$TMP_DIR/outsider.json"
OUTSIDER_ID="$(json_field "$TMP_DIR/outsider.json" id)"
[ -n "$OUTSIDER_ID" ] || fail "creating the drill outsider failed"
net_curl -X POST "$API2/v0/tokens/exchange" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"$OUTSIDER_NAME\",\"password\":\"$OUTSIDER_PASS\"}" > "$TMP_DIR/outsider-token.json"
OUTSIDER_TOKEN="$(json_field "$TMP_DIR/outsider-token.json" token)"
[ -n "$OUTSIDER_TOKEN" ] || fail "the drill outsider exchange failed"
code="$(net_status -H "Authorization: Bearer $OUTSIDER_TOKEN" -X POST "$API2/v0/definitions" -H 'content-type: application/json' -d '{"definition":{"name":"ha-denied","version":1,"steps":[]}}')"
[ "$code" = "403" ] || fail "outsider publish on app-api-2 -> $code (want 403)"
net_curl -o /dev/null -H "$AUTH" -X POST "$API2/v0/principals/$OUTSIDER_ID/disable"
pass "outsider human role stays denied (403) on app-api-2 and was disabled"

# Guarded workflow command through the host-published gateway while
# app-api-1 is down (also proves no real vendor call is needed).
GW_WF_EXEC="$(new_uuid)"
[ "$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -H "$AUTH" -H 'content-type: application/json' \
    -X POST "$GW/v0/executions" \
    -d "{\"name\":\"$WF_DEF\",\"version\":1,\"execution_id\":\"$GW_WF_EXEC\",\"input\":{\"drill\":\"gateway-api-failover\"}}")" = "201" ] \
    || fail "guarded workflow start via gateway on app-api-2 failed"
[ "$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -H "$AUTH" -X POST "$GW/v0/executions/$GW_WF_EXEC/cancel")" = "202" ] \
    || fail "guarded workflow cancel via gateway on app-api-2 failed"
pass "guarded workflow start + cancel through the gateway succeeded on app-api-2"

"${COMPOSE[@]}" up -d --force-recreate --wait app-api-1 >/dev/null 2>&1
CURL_SVC="app-api-1"
for api in "$API1" "$API2"; do
    [ "$(net_status "$api/healthz")" = "200" ] || fail "$api did not return healthy"
done
for _ in 1 2 3 4 5 6; do
    [ "$(curl -s -o "$CURL_DEVNULL" -w '%{http_code}' -H "$AUTH" "$GW/v0/projects")" = "200" ] || fail "gateway read after api-1 recovery failed"
done
pass "app-api-1 restarted healthy and the gateway serves both replicas"

echo "== 6. final single-executor tick audit and cleanup =="
for pair in "workitems:workitems_scheduled_ticks" "launcher:launcher_scheduled_ticks" "sandbox:sandbox_scheduled_ticks"; do
    db="${pair%%:*}"; tbl="${pair#*:}"
    bad="$(psql_db "$db" "SELECT count(*) FROM $tbl WHERE completed_at IS NOT NULL AND attempts <> 1")"
    [ "$bad" = "0" ] || fail "$tbl recorded a tick completed more than once"
done
WORKITEMS_TICKS_AFTER="$(psql_db workitems "SELECT count(*) FROM workitems_scheduled_ticks WHERE completed_at IS NOT NULL")"
[ "$WORKITEMS_TICKS_AFTER" -gt "$WORKITEMS_TICKS_BEFORE" ] || fail "no new scheduled ticks completed during the drill"
OWNERS_SEEN="$(psql_db workitems "SELECT count(DISTINCT owner_replica_id) FROM workitems_scheduled_ticks WHERE completed_at IS NOT NULL")"
pass "single-executor ticks held across the whole drill ($WORKITEMS_TICKS_BEFORE -> $WORKITEMS_TICKS_AFTER completed, $OWNERS_SEEN distinct owners)"

# Immutable versioned drill definitions stay as workflow history; the
# synthetic outbox probe was deleted above and no sandbox env remains.
LEFT_ENVS="$(docker ps -a --filter "label=io.aioverload.managed=true" --format '{{.ID}}' | wc -l | tr -d ' ')"
[ "$LEFT_ENVS" = "0" ] || fail "$LEFT_ENVS managed sandbox containers remain after the drill"
pass "zero managed sandbox containers remain"

echo "the M3 Compose HA failover drill passed"
