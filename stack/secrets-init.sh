#!/usr/bin/env bash
# Phase 0 of the standalone stack (ADR-0032 M1b): generates the local
# secrets ONCE — database/NATS passwords (distinct per service), the admin
# bootstrap password, the token signing keypair, the S3 credential pair,
# the webhook secret — renders the NATS config, and writes the per-service
# env files. It REFUSES to overwrite an existing secrets directory: a
# regeneration would desynchronize the running volumes (the databases keep
# the old passwords). To start over, destroy the volumes explicitly first
# (see README, "Destroying the stack").
#
# Optional inputs (never committed, never printed):
#   KIMI_API_KEY                  — copied into the harness env when set;
#                                   otherwise an empty placeholder is
#                                   written and the README tells you how
#                                   to provide it before any agent run.
#   AIOVERLOAD_GITHUB_APP_KEY_PATH — path of the GitHub App private key PEM
#                                   to COPY (never read aloud) into the
#                                   secrets dir; when unset, a throwaway
#                                   RSA key is generated so the connector
#                                   boots (it never calls GitHub in R1).
set -euo pipefail

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="$STACK_DIR/secrets"

# Re-renders secrets/nats-server.conf from the committed template and the
# passwords already present in the env files — for when the template
# changes (e.g. an ACL fix) without regenerating any secret.
render_nats_conf() {
    local env_dir="$SECRETS_DIR/env"
    local iam_pw sandbox_pw harness_pw launcher_pw workflows_pw workitems_pw connector_pw
    iam_pw="$(grep '^IAM_NATS__PASSWORD=' "$env_dir/iam.env" | cut -d= -f2-)"
    sandbox_pw="$(grep '^SANDBOX_EVENTS__NATS_PASSWORD=' "$env_dir/sandbox.env" | cut -d= -f2-)"
    harness_pw="$(grep '^HARNESS_EVENTS__NATS_PASSWORD=' "$env_dir/harness.env" | cut -d= -f2-)"
    launcher_pw="$(grep '^LAUNCHER_EVENTS__NATS_PASSWORD=' "$env_dir/launcher.env" | cut -d= -f2-)"
    workflows_pw="$(grep '^WORKFLOWS_EVENTS__NATS_PASSWORD=' "$env_dir/workflows.env" | cut -d= -f2-)"
    workitems_pw="$(grep '^WORKITEMS_EVENTS__NATS_PASSWORD=' "$env_dir/workitems.env" | cut -d= -f2-)"
    connector_pw="$(grep '^GITHUB_CONNECTOR_EVENTS__NATS_PASSWORD=' "$env_dir/github-connector.env" | cut -d= -f2-)"
    sed \
        -e "s/__IAM_NATS_PASSWORD__/$iam_pw/g" \
        -e "s/__SANDBOX_NATS_PASSWORD__/$sandbox_pw/g" \
        -e "s/__HARNESS_NATS_PASSWORD__/$harness_pw/g" \
        -e "s/__LAUNCHER_NATS_PASSWORD__/$launcher_pw/g" \
        -e "s/__WORKFLOWS_NATS_PASSWORD__/$workflows_pw/g" \
        -e "s/__WORKITEMS_NATS_PASSWORD__/$workitems_pw/g" \
        -e "s/__GITHUB_CONNECTOR_NATS_PASSWORD__/$connector_pw/g" \
        "$STACK_DIR/nats/nats-server.conf.template" > "$SECRETS_DIR/nats-server.conf"
}

if [ "${1:-}" = "--render-nats" ]; then
    if [ ! -d "$SECRETS_DIR/env" ]; then
        echo "error: no secrets to render from — run secrets-init.sh first" >&2
        exit 1
    fi
    render_nats_conf
    echo "secrets/nats-server.conf re-rendered from the committed template (no secret regenerated)"
    exit 0
fi

if [ -d "$SECRETS_DIR" ] && [ -n "$(ls -A "$SECRETS_DIR" 2>/dev/null)" ]; then
    echo "error: $SECRETS_DIR already exists and is not empty — refusing to overwrite" >&2
    echo "the stack's secrets are generated once; to regenerate, first destroy the volumes explicitly (README)" >&2
    exit 1
fi

mkdir -p "$SECRETS_DIR/env" "$SECRETS_DIR/bootstrap"

rand_hex() {
    openssl rand -hex 24
}

# --- the Ed25519 token signing keypair (RFC 8410: the PKCS8/SPKI DER of an
# Ed25519 key ends with the raw 32-byte seed / public key). pasetors' v4
# secret key is the 64-byte expanded form seed || public. -------------------
KEY_PEM="$SECRETS_DIR/bootstrap/.signing-key.tmp.pem"
openssl genpkey -algorithm ed25519 -outform PEM -out "$KEY_PEM" 2>/dev/null
openssl pkey -in "$KEY_PEM" -outform DER 2>/dev/null | tail -c 32 > "$SECRETS_DIR/bootstrap/.seed.bin"
openssl pkey -in "$KEY_PEM" -pubout -outform DER 2>/dev/null | tail -c 32 > "$SECRETS_DIR/bootstrap/.pub.bin"
SIGNING_SECRET="$(cat "$SECRETS_DIR/bootstrap/.seed.bin" "$SECRETS_DIR/bootstrap/.pub.bin" | base64 -w0)"
SIGNING_PUBLIC="$(base64 -w0 < "$SECRETS_DIR/bootstrap/.pub.bin")"
rm -f "$KEY_PEM" "$SECRETS_DIR/bootstrap/.seed.bin" "$SECRETS_DIR/bootstrap/.pub.bin"
if [ -z "$SIGNING_SECRET" ] || [ -z "$SIGNING_PUBLIC" ]; then
    echo "error: the Ed25519 keypair generation failed" >&2
    exit 1
fi

# --- passwords and credential pairs ----------------------------------------
POSTGRES_SUPER_PASSWORD="$(rand_hex)"
IAM_DB_PASSWORD="$(rand_hex)"
SANDBOX_DB_PASSWORD="$(rand_hex)"
HARNESS_DB_PASSWORD="$(rand_hex)"
LAUNCHER_DB_PASSWORD="$(rand_hex)"
CONNECTORS_DB_PASSWORD="$(rand_hex)"
WORKFLOWS_DB_PASSWORD="$(rand_hex)"
WORKITEMS_DB_PASSWORD="$(rand_hex)"

IAM_NATS_PASSWORD="$(rand_hex)"
SANDBOX_NATS_PASSWORD="$(rand_hex)"
HARNESS_NATS_PASSWORD="$(rand_hex)"
LAUNCHER_NATS_PASSWORD="$(rand_hex)"
WORKFLOWS_NATS_PASSWORD="$(rand_hex)"
WORKITEMS_NATS_PASSWORD="$(rand_hex)"
GITHUB_CONNECTOR_NATS_PASSWORD="$(rand_hex)"

ADMIN_PASSWORD="$(rand_hex)"
S3_ACCESS_KEY_ID="stack$(openssl rand -hex 8)"
S3_SECRET_ACCESS_KEY="$(openssl rand -hex 24)"
WEBHOOK_SECRET="$(rand_hex)"

# --- the GitHub App private key: copied, never read aloud ------------------
if [ -n "${AIOVERLOAD_GITHUB_APP_KEY_PATH:-}" ]; then
    if [ ! -f "$AIOVERLOAD_GITHUB_APP_KEY_PATH" ]; then
        echo "error: AIOVERLOAD_GITHUB_APP_KEY_PATH does not name a file" >&2
        exit 1
    fi
    cp "$AIOVERLOAD_GITHUB_APP_KEY_PATH" "$SECRETS_DIR/github-app.pem"
    echo "copied the GitHub App private key into secrets/github-app.pem (never printed)"
else
    openssl genrsa -out "$SECRETS_DIR/github-app.pem" 2048 2>/dev/null
    echo "no AIOVERLOAD_GITHUB_APP_KEY_PATH set: wrote a THROWAWAY RSA key so the connector boots (it never calls GitHub in R1)"
fi

# --- the KIMI key: presence only, never printed ----------------------------
KIMI_VALUE="${KIMI_API_KEY:-}"
if [ -n "$KIMI_VALUE" ]; then
    echo "KIMI_API_KEY found in the environment: written into the harness env (never printed)"
else
    echo "note: KIMI_API_KEY is not set — the harness env carries an empty placeholder; see README before any agent run"
fi

# --- postgres ---------------------------------------------------------------
cat > "$SECRETS_DIR/postgres.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
POSTGRES_PASSWORD=$POSTGRES_SUPER_PASSWORD
IAM_DB_PASSWORD=$IAM_DB_PASSWORD
SANDBOX_DB_PASSWORD=$SANDBOX_DB_PASSWORD
HARNESS_DB_PASSWORD=$HARNESS_DB_PASSWORD
LAUNCHER_DB_PASSWORD=$LAUNCHER_DB_PASSWORD
CONNECTORS_DB_PASSWORD=$CONNECTORS_DB_PASSWORD
WORKFLOWS_DB_PASSWORD=$WORKFLOWS_DB_PASSWORD
WORKITEMS_DB_PASSWORD=$WORKITEMS_DB_PASSWORD
EOF

# --- the per-service env files ----------------------------------------------
cat > "$SECRETS_DIR/env/iam.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
IAM_DB__URL=postgres://iam:$IAM_DB_PASSWORD@postgres:5432/iam
IAM_NATS__URL=nats://nats:4222
IAM_NATS__USER=iam
IAM_NATS__PASSWORD=$IAM_NATS_PASSWORD
IAM_TOKEN__SIGNING_KEY=$SIGNING_SECRET
IAM_TOKEN__SIGNING_PUBLIC_KEY=$SIGNING_PUBLIC
IAM_BOOTSTRAP__ADMIN_PASSWORD=$ADMIN_PASSWORD
EOF

cat > "$SECRETS_DIR/env/sandbox.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
SANDBOX_DB__URL=postgres://sandbox:$SANDBOX_DB_PASSWORD@postgres:5432/sandbox
SANDBOX_EVENTS__NATS_URL=nats://nats:4222
SANDBOX_EVENTS__NATS_USER=sandbox
SANDBOX_EVENTS__NATS_PASSWORD=$SANDBOX_NATS_PASSWORD
SANDBOX_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
EOF

cat > "$SECRETS_DIR/env/harness.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
HARNESS_DB__URL=postgres://harness:$HARNESS_DB_PASSWORD@postgres:5432/harness
HARNESS_EVENTS__NATS_URL=nats://nats:4222
HARNESS_EVENTS__NATS_USER=harness
HARNESS_EVENTS__NATS_PASSWORD=$HARNESS_NATS_PASSWORD
HARNESS_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
HARNESS_S3__ACCESS_KEY_ID=$S3_ACCESS_KEY_ID
HARNESS_S3__SECRET_ACCESS_KEY=$S3_SECRET_ACCESS_KEY
KIMI_API_KEY=$KIMI_VALUE
EOF

cat > "$SECRETS_DIR/env/launcher.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
LAUNCHER_DB__URL=postgres://launcher:$LAUNCHER_DB_PASSWORD@postgres:5432/launcher
LAUNCHER_EVENTS__NATS_URL=nats://nats:4222
LAUNCHER_EVENTS__NATS_USER=launcher
LAUNCHER_EVENTS__NATS_PASSWORD=$LAUNCHER_NATS_PASSWORD
LAUNCHER_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
LAUNCHER_ARTIFACTS__S3__ACCESS_KEY_ID=$S3_ACCESS_KEY_ID
LAUNCHER_ARTIFACTS__S3__SECRET_ACCESS_KEY=$S3_SECRET_ACCESS_KEY
EOF

cat > "$SECRETS_DIR/env/workflows.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
WORKFLOWS_DB__URL=postgres://workflows:$WORKFLOWS_DB_PASSWORD@postgres:5432/workflows
WORKFLOWS_EVENTS__NATS_URL=nats://nats:4222
WORKFLOWS_EVENTS__NATS_USER=workflows
WORKFLOWS_EVENTS__NATS_PASSWORD=$WORKFLOWS_NATS_PASSWORD
WORKFLOWS_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
EOF

cat > "$SECRETS_DIR/env/workitems.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
WORKITEMS_DB__URL=postgres://workitems:$WORKITEMS_DB_PASSWORD@postgres:5432/workitems
WORKITEMS_EVENTS__NATS_URL=nats://nats:4222
WORKITEMS_EVENTS__NATS_USER=workitems
WORKITEMS_EVENTS__NATS_PASSWORD=$WORKITEMS_NATS_PASSWORD
WORKITEMS_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
EOF

cat > "$SECRETS_DIR/env/github-connector.env" <<EOF
# Generated by secrets-init.sh — a secret file, git-ignored.
GITHUB_CONNECTOR_DB__URL=postgres://connectors:$CONNECTORS_DB_PASSWORD@postgres:5432/connectors
GITHUB_CONNECTOR_EVENTS__NATS_URL=nats://nats:4222
GITHUB_CONNECTOR_EVENTS__NATS_USER=github-connector
GITHUB_CONNECTOR_EVENTS__NATS_PASSWORD=$GITHUB_CONNECTOR_NATS_PASSWORD
GITHUB_CONNECTOR_GUARD__TOKEN_PUBLIC_KEY=$SIGNING_PUBLIC
GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET=$WEBHOOK_SECRET
GITHUB_CONNECTOR_OBJECTS__S3__ACCESS_KEY_ID=$S3_ACCESS_KEY_ID
GITHUB_CONNECTOR_OBJECTS__S3__SECRET_ACCESS_KEY=$S3_SECRET_ACCESS_KEY
EOF

# --- the token env files: placeholders until the bootstrap mints the real
# tokens (phase 3), so `docker compose config` always validates -------------
for var in WORKITEMS_IAM__SERVICE_TOKEN WORKFLOWS_IAM__SERVICE_TOKEN GITHUB_CONNECTOR_IAM__SERVICE_TOKEN; do
    service="${var%%_IAM__SERVICE_TOKEN}"
    file="$(echo "$service" | tr '[:upper:]_' '[:lower:]-')-service.token.env"
    cat > "$SECRETS_DIR/env/$file" <<EOF
# Placeholder written by secrets-init.sh — the bootstrap's identities phase
# replaces it with the real token. A secret file once real.
$var=__PENDING_BOOTSTRAP__
EOF
done
cat > "$SECRETS_DIR/env/launcher-service.token.env" <<EOF
# Placeholder written by secrets-init.sh — the bootstrap's identities phase
# replaces it with the real token. A secret file once real.
LAUNCHER_SANDBOX__SERVICE_TOKEN=__PENDING_BOOTSTRAP__
LAUNCHER_HARNESS_API__SERVICE_TOKEN=__PENDING_BOOTSTRAP__
EOF

# --- the bootstrap's admin credential ---------------------------------------
printf '%s\n' "$ADMIN_PASSWORD" > "$SECRETS_DIR/bootstrap/admin-password"
# The admin login name the bootstrap and the smoke authenticate with. Kept
# in a file (never hard-coded) so a rotated local admin keeps the stack
# tooling working — the readers default to `admin` when it is absent.
printf '%s\n' "admin" > "$SECRETS_DIR/bootstrap/admin-username"

# --- the NATS config, rendered from the committed template (the env files
# now exist, so the shared renderer reads the passwords from them) -----------
render_nats_conf

# --- restrictive permissions, where the OS allows ----------------------------
chmod 700 "$SECRETS_DIR" 2>/dev/null || true
chmod 600 "$SECRETS_DIR"/postgres.env "$SECRETS_DIR"/nats-server.conf \
    "$SECRETS_DIR"/github-app.pem "$SECRETS_DIR"/env/*.env \
    "$SECRETS_DIR"/bootstrap/admin-password 2>/dev/null || true

echo "secrets generated under $SECRETS_DIR (git-ignored)"
