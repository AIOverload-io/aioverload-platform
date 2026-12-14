#!/bin/sh
# The NATS ACL proofs of the local stack (ADR-0032 M1b, ADR-0038/ADR-0039
# M3 Compose HA), run as a one-shot in the nats-box image on the private
# network. For every one of the eight identities (six worker domain
# identities, `harness`, and the split `app-api` identity): a positive proof
# (its own stream or subscription answers) and negative proofs (another
# module's stream and subject are denied). A wrong password is refused.
# Finally the workflows identity publishes one forged action command (no
# publisher proof) so the connector's guard produces a denied-and-audited
# decision — the connector's audit-trail proof, asserted by http-audit.sh.
#
# The service passwords are read from the mounted secrets, never printed.
# NATS_ACL_SERVER / NATS_ACL_ENVDIR override the coordinates for an
# out-of-compose run (a throwaway server rendered from the same template);
# the compose smoke uses the defaults.
set -eu

SERVER="${NATS_ACL_SERVER:-nats://nats:4222}"
ENVDIR="${NATS_ACL_ENVDIR:-/secrets/env}"

pw() {
    grep "^$2=" "$ENVDIR/$1" | cut -d= -f2-
}

IAM_PW=$(pw iam.env IAM_NATS__PASSWORD)
APP_API_PW=$(pw app-api.env STACK_APP_API_NATS_PASSWORD)
SANDBOX_PW=$(pw app.env SANDBOX_EVENTS__NATS_PASSWORD)
HARNESS_PW=$(pw harness.env HARNESS_EVENTS__NATS_PASSWORD)
LAUNCHER_PW=$(pw app.env LAUNCHER_EVENTS__NATS_PASSWORD)
WORKFLOWS_PW=$(pw app.env WORKFLOWS_EVENTS__NATS_PASSWORD)
WORKITEMS_PW=$(pw app.env WORKITEMS_EVENTS__NATS_PASSWORD)
CONNECTOR_PW=$(pw app.env GITHUB_CONNECTOR_EVENTS__NATS_PASSWORD)

failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

# The command must succeed.
expect_ok() {
    desc="$1"; shift
    if nats --server "$SERVER" "$@" >/dev/null 2>&1; then pass "$desc"; else bad "$desc"; fi
}
# The command must fail: a denied publish gets no answer (timeout) and a
# denied request errors — any non-zero exit is the denial.
expect_denied() {
    desc="$1"; shift
    rc=0
    timeout 10 nats --server "$SERVER" "$@" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then bad "$desc (unexpectedly allowed)"; else pass "$desc (denied)"; fi
}
# A subscribe that must be denied: an ALLOWED subscribe listens until the
# timeout kills it (124 for GNU timeout, 143 = 128+SIGTERM for busybox);
# a fast non-zero exit is the server's refusal.
listened() { [ "$1" -eq 124 ] || [ "$1" -eq 143 ]; }
expect_sub_denied() {
    desc="$1"; subj="$2"; shift 2
    rc=0
    timeout 3 nats --server "$SERVER" sub "$subj" "$@" >/dev/null 2>&1 || rc=$?
    if listened "$rc"; then bad "$desc (subscribe allowed)"; else pass "$desc (denied)"; fi
}
# A subscribe that must be allowed: listening until the timeout is the proof.
expect_sub_ok() {
    desc="$1"; subj="$2"; shift 2
    rc=0
    timeout 3 nats --server "$SERVER" sub "$subj" "$@" >/dev/null 2>&1 || rc=$?
    if listened "$rc"; then pass "$desc"; else bad "$desc (subscribe refused)"; fi
}

# iam — the audit trail's publisher and only subscriber; no stream of its own.
expect_sub_ok "iam subscribes iam.v0.audit.>" "iam.v0.audit.>" --user iam --password "$IAM_PW"
expect_sub_denied "iam cannot subscribe sandbox.v0.>" "sandbox.v0.>" --user iam --password "$IAM_PW"
expect_denied "iam cannot read SANDBOX_CMD" stream info SANDBOX_CMD --user iam --password "$IAM_PW"

# app-api — the split API replicas' shared least-privilege identity:
# command publishes + correlated replies only, zero $JS.API admin, zero
# audit or lifecycle publishes, zero foreign subscriptions.
expect_sub_ok "app-api subscribes sandbox replies" "sandbox.v0.env.*.evt.reply" --user app-api --password "$APP_API_PW"
expect_sub_ok "app-api subscribes launcher replies" "launcher.v0.run.*.evt.reply" --user app-api --password "$APP_API_PW"
expect_sub_ok "app-api subscribes workflow execution replies" "workflows.v0.execution.*.evt.reply" --user app-api --password "$APP_API_PW"
expect_sub_ok "app-api subscribes workflow approval replies" "workflows.v0.approval.*.evt.reply" --user app-api --password "$APP_API_PW"
expect_sub_ok "app-api subscribes publish acks (_INBOX.>)" "_INBOX.>" --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot read SANDBOX_CMD" stream info SANDBOX_CMD --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot read LAUNCHER_CMD" stream info LAUNCHER_CMD --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot read WORKFLOWS_CMD" stream info WORKFLOWS_CMD --user app-api --password "$APP_API_PW"
expect_sub_denied "app-api cannot subscribe the audit trail" "iam.v0.audit.>" --user app-api --password "$APP_API_PW"
expect_sub_denied "app-api cannot subscribe run.v0.completed" "run.v0.completed" --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish audit facts" pub "iam.v0.audit.deny" probe --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish sandbox lifecycle" pub "sandbox.v0.env.created" probe --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish run lifecycle" pub "run.v0.completed" probe --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish workflow definition commands" pub "workflows.v0.definition.v1.cmd.publish" probe --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish workitems item commands" pub "workitems.v0.item.0192c0de-0000-7000-8000-0000000000cc.cmd.assign" probe --user app-api --password "$APP_API_PW"
expect_denied "app-api cannot publish harness session commands" pub "harness.v0.session.0192c0de-0000-7000-8000-0000000000cc.cmd.stop" probe --user app-api --password "$APP_API_PW"

# sandbox — its own stream only.
expect_ok "sandbox reads SANDBOX_CMD" stream info SANDBOX_CMD --user sandbox --password "$SANDBOX_PW"
expect_denied "sandbox cannot read WORKFLOWS_CMD" stream info WORKFLOWS_CMD --user sandbox --password "$SANDBOX_PW"
expect_sub_denied "sandbox cannot subscribe run.v0.completed" run.v0.completed --user sandbox --password "$SANDBOX_PW"

# harness — its own stream only.
expect_ok "harness reads HARNESS_CMD" stream info HARNESS_CMD --user harness --password "$HARNESS_PW"
expect_denied "harness cannot read SANDBOX_CMD" stream info SANDBOX_CMD --user harness --password "$HARNESS_PW"
expect_sub_denied "harness cannot subscribe sandbox.v0.env.created" sandbox.v0.env.created --user harness --password "$HARNESS_PW"

# launcher — its own stream only.
expect_ok "launcher reads LAUNCHER_CMD" stream info LAUNCHER_CMD --user launcher --password "$LAUNCHER_PW"
expect_denied "launcher cannot read HARNESS_CMD" stream info HARNESS_CMD --user launcher --password "$LAUNCHER_PW"
expect_sub_denied "launcher cannot subscribe workitems.v0.item.created" workitems.v0.item.created --user launcher --password "$LAUNCHER_PW"

# workflows — its command stream and the effects stream.
expect_ok "workflows reads WORKFLOWS_CMD" stream info WORKFLOWS_CMD --user workflows --password "$WORKFLOWS_PW"
expect_ok "workflows reads WORKFLOWS_EFFECTS" stream info WORKFLOWS_EFFECTS --user workflows --password "$WORKFLOWS_PW"
expect_denied "workflows cannot read LAUNCHER_CMD" stream info LAUNCHER_CMD --user workflows --password "$LAUNCHER_PW"
expect_sub_denied "workflows cannot subscribe workitems.v0.item.created" workitems.v0.item.created --user workflows --password "$WORKFLOWS_PW"

# workitems — its command stream and its action stream.
expect_ok "workitems reads WORKITEMS_CMD" stream info WORKITEMS_CMD --user workitems --password "$WORKITEMS_PW"
expect_ok "workitems reads WORKITEMS_ACTION_CMD" stream info WORKITEMS_ACTION_CMD --user workitems --password "$WORKITEMS_PW"
expect_denied "workitems cannot read WORKFLOWS_CMD" stream info WORKFLOWS_CMD --user workitems --password "$WORKITEMS_PW"
expect_sub_denied "workitems cannot subscribe run.v0.completed" run.v0.completed --user workitems --password "$WORKITEMS_PW"

# github-connector — its action stream only.
expect_ok "github-connector reads CONNECTOR_GITHUB_CMD" stream info CONNECTOR_GITHUB_CMD --user github-connector --password "$CONNECTOR_PW"
expect_denied "github-connector cannot read WORKFLOWS_CMD" stream info WORKFLOWS_CMD --user github-connector --password "$CONNECTOR_PW"
expect_sub_denied "github-connector cannot subscribe run.v0.completed" run.v0.completed --user github-connector --password "$CONNECTOR_PW"

# A wrong password is refused at connect time.
expect_denied "a wrong password is refused" stream info SANDBOX_CMD --user sandbox --password wrong-password

# The own-command denies (N4): a daemon may never publish COMMANDS to
# itself — the broad own-domain allow would otherwise include its .cmd.>
# subjects. The nats CLI surfaces a publish denial synchronously (exit 1).
ID="0192c0de-0000-7000-8000-0000000000cc"
expect_denied "sandbox cannot publish its own env commands" pub "sandbox.v0.env.$ID.cmd.destroy" probe --user sandbox --password "$SANDBOX_PW"
expect_denied "harness cannot publish its own session commands" pub "harness.v0.session.$ID.cmd.stop" probe --user harness --password "$HARNESS_PW"
expect_denied "launcher cannot publish its own run commands" pub "launcher.v0.run.$ID.cmd.stop" probe --user launcher --password "$LAUNCHER_PW"
expect_denied "workitems cannot publish its own item commands" pub "workitems.v0.item.$ID.cmd.assign" probe --user workitems --password "$WORKITEMS_PW"

# The legitimate cross-module command publishes still work (the denies
# above must not break the proven path): workflows drives runs and action
# invokes, workitems publishes its action outcomes, and the connector
# publishes exactly the import_external workitems command (ADR-0035 §6).
# In split mode there is no in-process LocalFlowCommands: workitems::ops
# drives Flow through StartClient on the workflows bus (worker) or the
# app-api bus (API), while the workitems NATS identity itself stays denied.
expect_denied "workitems cannot publish an execution start (rides the workflows/app-api bus)" pub "workflows.v0.execution.$ID.cmd.start" probe --user workitems --password "$WORKITEMS_PW"
expect_sub_denied "workitems cannot subscribe the execution replies" "workflows.v0.execution.*.evt.reply" --user workitems --password "$WORKITEMS_PW"
expect_ok "workitems publishes its action outcome" pub "workflows.v0.action.workitems.$ID.evt.completed" probe --user workitems --password "$WORKITEMS_PW"
expect_ok "workflows publishes a run stop" pub "launcher.v0.run.$ID.cmd.stop" probe --user workflows --password "$WORKFLOWS_PW"
expect_ok "workflows publishes an action invoke" pub "workflows.v0.action.github.$ID.cmd.invoke" probe --user workflows --password "$WORKFLOWS_PW"
expect_ok "workflows publishes an execution start (split StartClient)" pub "workflows.v0.execution.$ID.cmd.start" probe --user workflows --password "$WORKFLOWS_PW"
expect_sub_ok "workflows subscribes the execution replies (split StartClient)" "workflows.v0.execution.*.evt.reply" --user workflows --password "$WORKFLOWS_PW"
expect_denied "workflows still cannot publish definition commands" pub "workflows.v0.definition.v1.cmd.publish" probe --user workflows --password "$WORKFLOWS_PW"
expect_denied "workflows still cannot publish approval commands" pub "workflows.v0.approval.$ID.cmd.decide" probe --user workflows --password "$WORKFLOWS_PW"
expect_ok "launcher publishes a sandbox env command (direct worker leg)" pub "sandbox.v0.env.$ID.cmd.inspect" probe --user launcher --password "$LAUNCHER_PW"
expect_sub_ok "launcher subscribes the sandbox replies" "sandbox.v0.env.*.evt.reply" --user launcher --password "$LAUNCHER_PW"
expect_ok "app-api publishes a run stop" pub "launcher.v0.run.$ID.cmd.stop" probe --user app-api --password "$APP_API_PW"
expect_ok "app-api publishes an execution start" pub "workflows.v0.execution.$ID.cmd.start" probe --user app-api --password "$APP_API_PW"
expect_ok "app-api publishes an approval decide" pub "workflows.v0.approval.$ID.cmd.decide" probe --user app-api --password "$APP_API_PW"
expect_ok "app-api publishes the webhook import command" pub "workitems.v0.item.$ID.cmd.import_external" probe --user app-api --password "$APP_API_PW"
expect_ok "github-connector publishes the import command" pub "workitems.v0.item.$ID.cmd.import_external" probe --user github-connector --password "$CONNECTOR_PW"

# The connector's confinement is EXACT (ADR-0035 §6, ADR-0036): no other
# workitems verb, no foreign publisher on the import subject (the
# workitems guard's machine-only predicate is the second wall behind this
# ACL) — and, the triage vertical removed, no execution start and no
# execution-reply subscription at all: the transport denies what the code
# can no longer attempt.
expect_denied "github-connector cannot publish another item verb" pub "workitems.v0.item.$ID.cmd.assign" probe --user github-connector --password "$CONNECTOR_PW"
expect_denied "github-connector cannot publish a project command" pub "workitems.v0.project.$ID.cmd.archive" probe --user github-connector --password "$CONNECTOR_PW"
expect_denied "github-connector cannot publish an execution start" pub "workflows.v0.execution.$ID.cmd.start" probe --user github-connector --password "$CONNECTOR_PW"
expect_sub_denied "github-connector cannot subscribe the execution replies" "workflows.v0.execution.*.evt.reply" --user github-connector --password "$CONNECTOR_PW"
expect_denied "sandbox cannot publish the import command" pub "workitems.v0.item.$ID.cmd.import_external" probe --user sandbox --password "$SANDBOX_PW"
expect_denied "workflows cannot publish the import command" pub "workitems.v0.item.$ID.cmd.import_external" probe --user workflows --password "$WORKFLOWS_PW"

# The forged action command: well-formed envelope, no publisher proof. The
# workflows identity may publish the subject; the connector's guard must
# deny it and audit the denial (asserted by http-audit.sh).
ENVELOPE='{"id":"0192c0de-0000-7000-8000-0000000000aa","source":"stack-smoke","timestamp":"2026-12-09T00:00:00Z","schema_version":0,"payload":{}}'
expect_ok "the workflows identity publishes the forged probe command" \
    pub workflows.v0.action.github.0192c0de-0000-7000-8000-0000000000aa.cmd.invoke "$ENVELOPE" \
    --user workflows --password "$WORKFLOWS_PW"

if [ "$failures" -gt 0 ]; then
    echo "the NATS ACL proofs FAILED ($failures)"
    exit 1
fi
echo "all NATS ACL proofs passed"
