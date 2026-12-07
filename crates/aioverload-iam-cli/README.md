# aioverload-iam-cli

The IAM admin CLI of the AiOverload platform: signs operators in, manages
principals, roles and API keys, mints delegations and NATS credentials,
queries the audit trail and the running environments, and generates the
operator-mode NATS bootstrap material. It talks to the
[`aioverload-iam-server`](../aioverload-iam-server) API (and, for
`envs-list`, the sandbox service) over HTTP.

## Signing in

```sh
cargo run -p aioverload-iam-cli -- --username admin --password ... principals-list
cargo run -p aioverload-iam-cli -- --api-key aio_... audit
cargo run -p aioverload-iam-cli -- --token <existing-bearer> envs-list
```

`--username` + `--password` (human sign-in) or `--api-key` (machine)
exchange credentials at `POST /v0/tokens/exchange`; `--token` (env
`IAM_TOKEN`) skips the sign-in with an existing bearer. `--server-url`
(env `IAM_SERVER_URL`) names the IAM server, `--sandbox-url` (env
`IAM_SANDBOX_URL`) the sandbox service, and the shared `CommonArgs` (from
`aioverload-shared`) carry the config/log/OTLP flags.

## The commands

| Command | What it does |
|---|---|
| `login` | signs in and prints the token, for scripts and pipelines |
| `principals-list` | lists humans, machines and agents known to the platform |
| `principals-create` | creates a human, machine or agent principal (`--kind`, `--name`, `--password` for humans, `--roles`, `--scopes`, `--disabled`) |
| `principals-get <id>` | reads one principal with its roles and delegations |
| `principals-roles <id>` | grants or revokes roles (`--grant`, `--revoke`, comma-separated) |
| `api-keys-create` | creates an API key for a principal and prints it once |
| `delegations-create` | mints a delegated agent with a strictly smaller scope subset (`--agent-name`, `--scopes`, `--ttl-seconds`) |
| `nats-credentials` | mints scoped NATS credentials (`--principal-id`, default the caller) |
| `audit` | queries the audit trail (`--kind`, `--action`, `--principal-id`, `--limit` default 50) |
| `envs-list` | lists running environments (the sandbox service) |
| `operator-init` | generates the operator-mode material (ADR-0021): the operator, the platform account with its signing key, the SYS account, the server config render, the resolver seed file and the IAM custody config — with the root seeds printed once as the intentional handover |
| `operator-push` | pushes the initial platform account JWT to the operator-mode server (`$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE`), from the custody config `operator-init` rendered |

The two `operator` commands are offline: no sign-in, no IAM server —
`operator-init` writes its files to `--out` (the `--nats-url` and
`--resolver-dir` the renders name), and the operator file section's
`Debug` redacts every seed.

## Telemetry and errors

The binary calls `aioverload_shared::init("iam-cli", ...)` at startup;
errors follow the shared convention — plain
`Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

## Tests

Unit tests cover the argument surface (all twelve operations parse, the
flags and defaults), the operator file section's redaction,
`operator-init`'s rendered bootstrap files, and a login/list/audit flow
against a stub server speaking the API's contract.

## License

Apache-2.0.
