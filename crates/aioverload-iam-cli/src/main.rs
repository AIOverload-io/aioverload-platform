//! The IAM admin CLI: signs operators in, manages principals, roles and API
//! keys, mints delegations and NATS credentials, and queries the audit trail
//! and running environments — the day-one ops surface without a web console.
//!
//! Every command talks to the IAM API (`POST /v0/tokens/exchange` to sign in,
//! then the guarded `/v0/*` routes with the bearer token); `envs list` talks
//! to the sandbox service's API, whose URL is configured separately.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::cli::CommonArgs;
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use uuid::Uuid;

/// The IAM server URL flag (env `IAM_SERVER_URL`).
const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";
/// The sandbox service URL flag (env `IAM_SANDBOX_URL`), for `envs`.
const DEFAULT_SANDBOX_URL: &str = "http://127.0.0.1:8081";

/// The admin CLI.
#[derive(Debug, Parser)]
#[command(
    name = "aioverload-iam-cli",
    about = "The IAM admin CLI: manage principals, roles, API keys, delegations, NATS credentials, the audit trail and environments."
)]
struct Cli {
    /// The IAM server URL.
    #[arg(long, env = "IAM_SERVER_URL", default_value = DEFAULT_SERVER_URL)]
    server_url: String,

    /// The sandbox service URL, for `envs`.
    #[arg(long, env = "IAM_SANDBOX_URL", default_value = DEFAULT_SANDBOX_URL)]
    sandbox_url: String,

    /// An existing bearer token; skips the sign-in.
    #[arg(long, env = "IAM_TOKEN")]
    token: Option<String>,

    /// The operator's login name (signs in with `--password`).
    #[arg(long)]
    username: Option<String>,

    /// The operator's password.
    #[arg(long)]
    password: Option<String>,

    /// A machine API key (signs in with the key instead).
    #[arg(long)]
    api_key: Option<String>,

    /// The shared platform flags.
    #[command(flatten)]
    common: CommonArgs,

    /// The operation.
    #[command(subcommand)]
    command: Command,
}

/// One operation of the CLI, one endpoint each.
#[derive(Debug, Subcommand)]
enum Command {
    /// Signs in and prints the token, for scripts and pipelines.
    Login,
    /// Lists humans, machines and agents known to the platform.
    PrincipalsList,
    /// Creates a human, machine or agent principal.
    PrincipalsCreate {
        /// The kind: human, machine or agent.
        #[arg(long)]
        kind: String,
        /// The unique name.
        #[arg(long)]
        name: String,
        /// The password (humans only).
        #[arg(long)]
        password: Option<String>,
        /// Roles to grant, comma-separated.
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
        /// Scopes to grant, comma-separated.
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// Create the principal disabled.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Reads one principal with its roles and delegations.
    PrincipalsGet {
        /// The principal id.
        id: Uuid,
    },
    /// Grants or revokes roles for a principal.
    PrincipalsRoles {
        /// The principal id.
        id: Uuid,
        /// Roles to grant, comma-separated.
        #[arg(long, value_delimiter = ',')]
        grant: Vec<String>,
        /// Roles to revoke, comma-separated.
        #[arg(long, value_delimiter = ',')]
        revoke: Vec<String>,
    },
    /// Creates an API key and prints it once.
    ApiKeysCreate {
        /// The principal the key belongs to.
        #[arg(long)]
        principal_id: Uuid,
        /// A name for the key.
        #[arg(long)]
        name: String,
    },
    /// Mints a delegated agent token with a strictly smaller scope subset.
    DelegationsCreate {
        /// The name of the agent principal to create.
        #[arg(long)]
        agent_name: String,
        /// The scopes to delegate, comma-separated.
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// How long the delegation lives, in seconds.
        #[arg(long)]
        ttl_seconds: Option<u64>,
    },
    /// Mints scoped NATS credentials for a principal (default: the caller).
    NatsCredentials {
        /// The target principal; defaults to the caller itself.
        #[arg(long)]
        principal_id: Option<Uuid>,
    },
    /// Queries the audit trail.
    Audit {
        /// Filter by kind: allow, deny, delegated or revoked.
        #[arg(long)]
        kind: Option<String>,
        /// Filter by action.
        #[arg(long)]
        action: Option<String>,
        /// Filter by principal.
        #[arg(long)]
        principal_id: Option<Uuid>,
        /// Page size.
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Lists running environments (the sandbox service).
    EnvsList,
    /// Generates the operator-mode material (ADR-0021): the operator, the
    /// platform account with its signing key, the SYS account, the server
    /// config render, the resolver seed file and the IAM custody config —
    /// with the root seeds printed once as the intentional handover.
    OperatorInit {
        /// The output directory for the rendered files.
        #[arg(long)]
        out: std::path::PathBuf,
        /// The NATS URL the IAM custody config points at.
        #[arg(long, default_value = "nats://127.0.0.1:4222")]
        nats_url: String,
        /// The resolver directory the server config render names.
        #[arg(long, default_value = "/data/resolver")]
        resolver_dir: String,
    },
    /// Pushes the initial platform account JWT to the operator-mode server
    /// (`$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE`), from the custody config
    /// `operator-init` rendered.
    OperatorPush {
        /// The `iam-operator.toml` file written by `operator-init`.
        #[arg(long)]
        config: std::path::PathBuf,
    },
    /// Generates the platform token signing keypair (Ed25519, base64 seed +
    /// public key) and writes it as an env file, refusing to overwrite.
    TokenKeygen {
        /// The output env file, e.g. `stack/secrets/iam-signing.env`.
        #[arg(long)]
        out: std::path::PathBuf,
        /// Overwrite an existing file — a rotation ceremony: every token
        /// issued under the previous key dies at the next verification.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// The standalone Compose stack's phased day-one bootstrap: machine
    /// identities, service tokens, the artifacts bucket and the workflow
    /// definitions. Admin day-one tooling, never a runtime service.
    StackBootstrap {
        /// The phase to run.
        #[command(subcommand)]
        phase: BootstrapPhase,
    },
}

/// The stack bootstrap phases, run by `stack/up.sh` in order.
#[derive(Debug, Subcommand)]
enum BootstrapPhase {
    /// Creates or reuses the machine principals declared in the machines
    /// file, grants their roles/scopes idempotently, reuses their API keys
    /// from the state file (creating them only when missing or refused),
    /// mints fresh service tokens and writes the per-service token env
    /// files; creates the artifacts bucket. Idempotent: a re-run rotates
    /// the tokens without duplicating principals or keys.
    Identities {
        /// The IAM server URL.
        #[arg(long, env = "IAM_SERVER_URL", default_value = DEFAULT_SERVER_URL)]
        iam_url: String,
        /// The admin login name.
        #[arg(long, default_value = "admin")]
        admin_username: String,
        /// The file holding the admin password (never a flag value).
        #[arg(long)]
        admin_password_file: std::path::PathBuf,
        /// The machine declarations (names, scopes, roles, token env vars).
        #[arg(long)]
        machines_file: std::path::PathBuf,
        /// The bootstrap state file (machine API keys — a secret, 0600).
        #[arg(long)]
        state_file: std::path::PathBuf,
        /// The directory the `<machine>.token.env` files are written to.
        #[arg(long)]
        env_dir: std::path::PathBuf,
        /// The S3 endpoint of the platform object store.
        #[arg(long)]
        s3_endpoint: String,
        /// The artifacts bucket to create.
        #[arg(long)]
        s3_bucket: String,
    },
    /// Publishes the committed workflow definitions through the guarded
    /// workflows API with the admin token — never a machine credential.
    /// Idempotent: an already-published definition is re-read and its
    /// content compared; a drift is an error, never an overwrite.
    Definitions {
        /// The IAM server URL.
        #[arg(long, env = "IAM_SERVER_URL", default_value = DEFAULT_SERVER_URL)]
        iam_url: String,
        /// The admin login name.
        #[arg(long, default_value = "admin")]
        admin_username: String,
        /// The file holding the admin password (never a flag value).
        #[arg(long)]
        admin_password_file: std::path::PathBuf,
        /// The workflows server URL.
        #[arg(long)]
        workflows_url: String,
        /// The directory holding the committed definition JSON files.
        #[arg(long)]
        definitions_dir: std::path::PathBuf,
    },
}

/// The resolved credentials of one CLI invocation.
struct Session {
    /// The HTTP client, authorized with the bearer token.
    client: reqwest::Client,
    /// The IAM server base URL.
    server: String,
    /// The sandbox service base URL.
    sandbox: String,
}

impl Session {
    /// Signs in (or adopts the given token) and builds the session.
    async fn login(cli: &Cli) -> SharedResult<Session> {
        let token = if let Some(token) = &cli.token {
            token.clone()
        } else {
            exchange(
                &reqwest::Client::new(),
                &cli.server_url,
                &cli.username,
                &cli.password,
                &cli.api_key,
            )
            .await?
        };
        let mut headers = reqwest::header::HeaderMap::new();
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| format!("the token is not header-safe: {e}"))?;
        headers.insert(reqwest::header::AUTHORIZATION, value);
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .map_err(|e| format!("failed to build the HTTP client: {e}"))?;
        Ok(Session {
            client,
            server: cli.server_url.clone(),
            sandbox: cli.sandbox_url.clone(),
        })
    }

    /// One authorized JSON call to the IAM API; errors carry the body.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> SharedResult<Value> {
        call(&self.client, &self.server, method, path, body).await
    }
}

/// One raw JSON call; used for the exchange (no session yet) and tests.
async fn call(
    client: &reqwest::Client,
    base: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> SharedResult<Value> {
    let mut request = client.request(method.clone(), format!("{base}{path}"));
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("the call to {base}{path} failed: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| format!("failed to read the response of {base}{path}: {e}"))?;
    let value: Value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text)
            .map_err(|e| format!("the response of {base}{path} is not JSON: {e}"))?
    };
    if !status.is_success() {
        let message = value["error"].as_str().unwrap_or(&text).to_string();
        return Err(format!("{method} {path} -> {status}: {message}").into());
    }
    Ok(value)
}

/// Exchanges credentials for a token.
async fn exchange(
    client: &reqwest::Client,
    base: &str,
    username: &Option<String>,
    password: &Option<String>,
    api_key: &Option<String>,
) -> SharedResult<String> {
    let body = match (api_key, username, password) {
        (Some(key), _, _) => json!({ "api_key": key }),
        (None, Some(username), Some(password)) => {
            json!({ "username": username, "password": password })
        }
        _ => {
            return Err(
                "no credentials: pass --token, --api-key, or --username with --password".into(),
            );
        }
    };
    let value = call(
        client,
        base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        Some(body),
    )
    .await?;
    Ok(value["token"]
        .as_str()
        .ok_or_else(|| "the exchange returned no token".to_string())?
        .to_string())
}

/// Runs one command against a session, printing human-readable output.
async fn run(session: &Session, command: &Command) -> SharedResult<()> {
    match command {
        Command::Login => {
            // The session already signed in; the token is in the client's
            // headers. Re-print it via a fresh exchange is not needed: the
            // caller passed the credentials, and login means: prove them.
            println!("signed in");
        }
        Command::PrincipalsList => {
            let value = session
                .call(reqwest::Method::GET, "/v0/principals", None)
                .await?;
            for principal in value.as_array().unwrap_or(&Vec::new()) {
                println!(
                    "{}\t{}\t{}\t{}",
                    principal["id"].as_str().unwrap_or("?"),
                    principal["kind"].as_str().unwrap_or("?"),
                    principal["name"].as_str().unwrap_or("?"),
                    if principal["disabled"].as_bool().unwrap_or(false) {
                        "disabled"
                    } else {
                        "active"
                    },
                );
            }
        }
        Command::PrincipalsCreate {
            kind,
            name,
            password,
            roles,
            scopes,
            disabled,
        } => {
            let mut body = json!({
                "kind": kind,
                "name": name,
                "roles": roles,
                "scopes": scopes,
                "disabled": disabled,
            });
            if let Some(password) = password {
                body["password"] = json!(password);
            }
            let value = session
                .call(reqwest::Method::POST, "/v0/principals", Some(body))
                .await?;
            println!("created {}", value["id"].as_str().unwrap_or("?"));
        }
        Command::PrincipalsGet { id } => {
            let value = session
                .call(reqwest::Method::GET, &format!("/v0/principals/{id}"), None)
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::PrincipalsRoles { id, grant, revoke } => {
            let value = session
                .call(
                    reqwest::Method::POST,
                    &format!("/v0/principals/{id}/roles"),
                    Some(json!({ "grant": grant, "revoke": revoke })),
                )
                .await?;
            println!(
                "roles now: {}",
                value["roles"]
                    .as_array()
                    .map(|roles| {
                        roles
                            .iter()
                            .filter_map(|role| role.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default()
            );
        }
        Command::ApiKeysCreate { principal_id, name } => {
            let value = session
                .call(
                    reqwest::Method::POST,
                    "/v0/api-keys",
                    Some(json!({ "principal_id": principal_id, "name": name })),
                )
                .await?;
            println!(
                "api key (shown once): {}",
                value["plaintext"].as_str().unwrap_or("?")
            );
        }
        Command::DelegationsCreate {
            agent_name,
            scopes,
            ttl_seconds,
        } => {
            let mut body = json!({
                "agent_name": agent_name,
                "scopes": scopes,
            });
            if let Some(ttl) = ttl_seconds {
                body["ttl_seconds"] = json!(ttl);
            }
            let value = session
                .call(reqwest::Method::POST, "/v0/delegations", Some(body))
                .await?;
            println!("agent {}", value["agent_id"].as_str().unwrap_or("?"));
            println!(
                "delegation {}",
                value["delegation_id"].as_str().unwrap_or("?")
            );
            println!(
                "token (short-lived): {}",
                value["token"].as_str().unwrap_or("?")
            );
        }
        Command::NatsCredentials { principal_id } => {
            let path = match principal_id {
                Some(id) => format!("/v0/nats-credentials?principal_id={id}"),
                None => "/v0/nats-credentials".to_string(),
            };
            let value = session.call(reqwest::Method::POST, &path, None).await?;
            println!("{}", value["credentials_file"].as_str().unwrap_or(""));
        }
        Command::Audit {
            kind,
            action,
            principal_id,
            limit,
        } => {
            let mut path = format!("/v0/audit?limit={limit}");
            if let Some(kind) = kind {
                path.push_str(&format!("&kind={kind}"));
            }
            if let Some(action) = action {
                path.push_str(&format!("&action={action}"));
            }
            if let Some(id) = principal_id {
                path.push_str(&format!("&principal_id={id}"));
            }
            let value = session.call(reqwest::Method::GET, &path, None).await?;
            for entry in value["entries"].as_array().unwrap_or(&Vec::new()) {
                println!(
                    "{}\t{}\t{}\t{}",
                    entry["occurred_at"].as_str().unwrap_or("?"),
                    entry["kind"].as_str().unwrap_or("?"),
                    entry["action"].as_str().unwrap_or("?"),
                    entry["principal_id"].as_str().unwrap_or("-"),
                );
            }
        }
        Command::EnvsList => {
            let value = call(
                &session.client,
                &session.sandbox,
                reqwest::Method::GET,
                "/v0/envs",
                None,
            )
            .await?;
            for env in value.as_array().unwrap_or(&Vec::new()) {
                println!("{}", serde_json::to_string(env)?);
            }
        }
        Command::OperatorInit { .. }
        | Command::OperatorPush { .. }
        | Command::TokenKeygen { .. }
        | Command::StackBootstrap { .. } => {
            return Err(
                "the operator, keygen and stack bootstrap commands run without a session".into(),
            );
        }
    }
    Ok(())
}

/// The `[operator]` section of the custody config `operator-init` renders.
/// The seeds are the platform's root secrets: redacted from
/// [`Debug`](std::fmt::Debug).
#[derive(serde::Deserialize)]
struct OperatorFileSection {
    /// The operator-mode NATS URL.
    url: String,
    /// The platform account public key.
    account_public_key: String,
    /// The account signing seed.
    account_signing_seed: String,
    /// The operator seed.
    operator_seed: String,
    /// The SYS account seed.
    sys_account_seed: String,
}

impl std::fmt::Debug for OperatorFileSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorFileSection")
            .field("url", &self.url)
            .field("account_public_key", &self.account_public_key)
            .field("account_signing_seed", &"<redacted>")
            .field("operator_seed", &"<redacted>")
            .field("sys_account_seed", &"<redacted>")
            .finish()
    }
}

/// The offline operator commands: no session, no server — the material and
/// the bus are the whole world.
async fn run_operator(command: &Command) -> SharedResult<()> {
    match command {
        Command::OperatorInit {
            out,
            nats_url,
            resolver_dir,
        } => {
            let material = aioverload_iam::operator::generate_bootstrap()?;
            let resolver = out.join("resolver");
            std::fs::create_dir_all(&resolver)
                .map_err(|e| format!("failed to create `{}`: {e}", resolver.display()))?;
            write_file(
                &out.join("nats-server.conf"),
                &material.render_server_config(resolver_dir),
            )?;
            write_file(
                &resolver.join(format!("{}.jwt", material.sys_account_public_key)),
                &material.sys_account_jwt,
            )?;
            write_file(
                &out.join("iam-operator.toml"),
                &material.render_iam_config(nats_url),
            )?;
            // The one-time handover: the root secrets, printed exactly once,
            // never logged, never written to a file by this tool.
            println!("{}", material.render_handover());
            println!("wrote {}", out.join("nats-server.conf").display());
            println!(
                "wrote {}",
                resolver
                    .join(format!("{}.jwt", material.sys_account_public_key))
                    .display()
            );
            println!(
                "wrote {} (secret: mount it into the IAM service)",
                out.join("iam-operator.toml").display()
            );
            println!(
                "next: seed the resolver directory with the .jwt file, start nats-server with nats-server.conf, then `operator-push --config {}/iam-operator.toml`",
                out.display()
            );
            Ok(())
        }
        Command::OperatorPush { config } => {
            use figment::providers::Format;
            let file: OperatorFileSection = figment::Figment::new()
                .merge(figment::providers::Toml::file(config))
                .extract()
                .map_err(|e| format!("failed to read `{}`: {e}", config.display()))?;
            let custody = aioverload_iam::operator::OperatorCustody::new(
                &file.account_public_key,
                &file.account_signing_seed,
                &file.operator_seed,
                &file.sys_account_seed,
            )?;
            let account_jwt = custody.build_account_jwt(&std::collections::BTreeMap::new())?;
            aioverload_iam::operator::push_account_jwt(
                &file.url,
                &custody,
                &account_jwt,
                3,
                std::time::Duration::from_millis(500),
            )
            .await?;
            println!(
                "the platform account {} is live on {}",
                file.account_public_key, file.url
            );
            Ok(())
        }
        _ => Err("not an operator command".into()),
    }
}

/// Writes one rendered file, creating parent directories.
fn write_file(path: &std::path::Path, content: &str) -> SharedResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }
    std::fs::write(path, content)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()).into())
}

/// Writes one secret-bearing file, restricting its permissions where the OS
/// allows it (Unix 0600; elsewhere the file relies on the directory's ACLs —
/// a Docker Desktop bind mount refuses the chmod, which is then a warning,
/// never a failure: the host's own ACLs are the boundary there).
fn write_secret_file(path: &std::path::Path, content: &str) -> SharedResult<()> {
    write_file(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            eprintln!(
                "warning: could not restrict the permissions of `{}`: {error}",
                path.display()
            );
        }
    }
    Ok(())
}

/// Reads one secret-bearing file, trimming the trailing newline; the value
/// is never logged.
fn read_secret_file(path: &std::path::Path) -> SharedResult<String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    let value = content.trim().to_string();
    if value.is_empty() {
        return Err(format!("`{}` is empty", path.display()).into());
    }
    Ok(value)
}

/// `token-keygen`: generates the platform's Ed25519 token signing keypair
/// and writes it as an env file. The seed is the platform's root secret —
/// the file is the only place it lands, never stdout, never a log.
fn token_keygen(out: &std::path::Path, force: bool) -> SharedResult<()> {
    if out.exists() && !force {
        return Err(format!(
            "`{}` already exists — refusing to overwrite the token signing key (pass --force only for a deliberate rotation: every issued token dies with the old key)",
            out.display()
        )
        .into());
    }
    let authority = aioverload_iam::token::TokenAuthority::generate()?;
    let (seed, public) = authority.to_config();
    let content = format!(
        "# The platform token signing keypair (Ed25519, base64), generated by\n\
         # `aioverload-iam-cli token-keygen`. The seed is a secret; the public\n\
         # key is distributed to every service's guard configuration.\n\
         IAM_TOKEN__SIGNING_KEY={seed}\n\
         IAM_TOKEN__SIGNING_PUBLIC_KEY={public}\n"
    );
    write_secret_file(out, &content)?;
    println!(
        "wrote the token signing keypair to {} (the seed is a secret; the public key is {})",
        out.display(),
        public
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The stack bootstrap (ADR-0032 M1b): the standalone Compose stack's phased
// day-one provisioning. Admin tooling over the guarded APIs — never a
// runtime service, never a business orchestrator.
// ---------------------------------------------------------------------------

/// The machine declarations of the stack (`stack/bootstrap/machines.json`):
/// data, not code — the identity set of the deployment is reviewable.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MachinesFile {
    /// The scopes granted to the day-one admin so it can delegate to
    /// agents (the factory journey): iam's strict-subset rule refuses a
    /// delegation from a principal holding no scopes, and the admin
    /// bootstrap grants the role alone.
    #[serde(default)]
    admin_scopes: Vec<String>,
    /// The machine principals the stack needs.
    machines: Vec<MachineSpec>,
}

/// One machine principal declaration.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineSpec {
    /// The principal name (unique).
    name: String,
    /// The scopes granted to the principal.
    #[serde(default)]
    scopes: Vec<String>,
    /// The roles granted to the principal.
    #[serde(default)]
    roles: Vec<String>,
    /// The env var names the machine's service token is written to (one
    /// token may feed several config keys of one service).
    tokens: Vec<String>,
    /// The token env file name, when it must differ from the default
    /// `<name>.token.env` (the compose env_file names are the contract).
    file: Option<String>,
}

/// The bootstrap's persisted state: the machine API keys, shown once at
/// creation and reused on every later run. A secret file, never mounted
/// into a daemon.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapState {
    /// The per-machine state, keyed by principal name.
    #[serde(default)]
    machines: std::collections::BTreeMap<String, MachineState>,
}

/// One machine's persisted state.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineState {
    /// The principal id.
    principal_id: Uuid,
    /// The API key id, kept so a replaced key can be revoked (absent in
    /// states written before this field existed — such a key cannot be
    /// revoked by id and is only abandoned, never used again).
    #[serde(default)]
    api_key_id: Option<Uuid>,
    /// The API key plaintext. A secret.
    api_key: String,
}

impl std::fmt::Debug for MachineState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MachineState")
            .field("principal_id", &self.principal_id)
            .field("api_key_id", &self.api_key_id)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

/// One machine's outcome, safe to print: never a token, never a key.
#[derive(Debug)]
struct MachineSummary {
    /// The principal name.
    name: String,
    /// The principal id.
    principal_id: Uuid,
    /// Whether the principal was created by this run.
    created: bool,
    /// The token env file written for the machine.
    env_file: std::path::PathBuf,
}

/// One definition's outcome, safe to print.
#[derive(Debug)]
struct DefinitionSummary {
    /// The definition name.
    name: String,
    /// The published version.
    version: u64,
    /// `true` when this run published it, `false` when it already existed
    /// with identical content.
    published: bool,
}

/// One authorized JSON call returning the status, for the calls whose
/// non-success answers carry meaning (the 409 of an already-published
/// definition).
async fn call_with_status(
    client: &reqwest::Client,
    base: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> SharedResult<(reqwest::StatusCode, Value)> {
    let mut request = client.request(method, format!("{base}{path}"));
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("the call to {base}{path} failed: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| format!("failed to read the response of {base}{path}: {e}"))?;
    // A non-JSON body (an S3 XML error, a plain-text answer) is carried as
    // a string: the status is what the caller of this raw variant reads.
    let value: Value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Ok((status, value))
}

/// Signs in with the admin password read from its file.
async fn admin_session(
    iam_url: &str,
    admin_username: &str,
    admin_password_file: &std::path::Path,
) -> SharedResult<reqwest::Client> {
    let password = read_secret_file(admin_password_file)?;
    let token = exchange(
        &reqwest::Client::new(),
        iam_url,
        &Some(admin_username.to_string()),
        &Some(password),
        &None,
    )
    .await?;
    let mut headers = reqwest::header::HeaderMap::new();
    let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|e| format!("the admin token is not header-safe: {e}"))?;
    headers.insert(reqwest::header::AUTHORIZATION, value);
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .map_err(|e| format!("failed to build the HTTP client: {e}").into())
}

/// The identities phase: machine principals, API keys, service tokens, the
/// token env files and the artifacts bucket. Prints nothing secret.
#[allow(clippy::too_many_arguments)]
async fn bootstrap_identities(
    iam_url: &str,
    admin_username: &str,
    admin_password_file: &std::path::Path,
    machines_file: &std::path::Path,
    state_file: &std::path::Path,
    env_dir: &std::path::Path,
    s3_endpoint: &str,
    s3_bucket: &str,
) -> SharedResult<Vec<MachineSummary>> {
    let raw = std::fs::read_to_string(machines_file)
        .map_err(|e| format!("failed to read `{}`: {e}", machines_file.display()))?;
    let machines: MachinesFile = serde_json::from_str(&raw)
        .map_err(|e| format!("`{}` is malformed: {e}", machines_file.display()))?;
    let mut state: BootstrapState = match std::fs::read_to_string(state_file) {
        Ok(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("`{}` is malformed: {e}", state_file.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BootstrapState::default(),
        Err(error) => {
            return Err(format!("failed to read `{}`: {error}", state_file.display()).into());
        }
    };
    let client = admin_session(iam_url, admin_username, admin_password_file).await?;
    let principals = call(
        &client,
        iam_url,
        reqwest::Method::GET,
        "/v0/principals",
        None,
    )
    .await?;
    let principals = principals
        .as_array()
        .ok_or_else(|| "the principals list is not an array".to_string())?;
    let mut summaries = Vec::new();
    for machine in &machines.machines {
        if machine.name.trim().is_empty() || machine.tokens.is_empty() {
            return Err("a machine declaration needs a name and at least one token env var".into());
        }
        let existing = principals.iter().find(|principal| {
            principal["name"].as_str() == Some(machine.name.as_str())
                && principal["kind"].as_str() == Some("machine")
        });
        let (principal_id, created) = match existing {
            Some(principal) => (
                principal["id"]
                    .as_str()
                    .ok_or_else(|| format!("machine `{}` has no id", machine.name))?
                    .parse::<Uuid>()
                    .map_err(|e| format!("machine `{}` has a bad id: {e}", machine.name))?,
                false,
            ),
            None => {
                let value = call(
                    &client,
                    iam_url,
                    reqwest::Method::POST,
                    "/v0/principals",
                    Some(json!({
                        "kind": "machine",
                        "name": machine.name,
                        "roles": machine.roles,
                        "scopes": machine.scopes,
                    })),
                )
                .await?;
                let id = value["id"]
                    .as_str()
                    .ok_or_else(|| format!("the creation of `{}` returned no id", machine.name))?
                    .parse::<Uuid>()
                    .map_err(|e| format!("machine `{}` has a bad id: {e}", machine.name))?;
                (id, true)
            }
        };
        // The grants are idempotent (`ON CONFLICT DO NOTHING`), so a re-run
        // heals a drifted principal instead of duplicating it.
        if !machine.roles.is_empty() {
            call(
                &client,
                iam_url,
                reqwest::Method::POST,
                &format!("/v0/principals/{principal_id}/roles"),
                Some(json!({ "grant": machine.roles, "revoke": [] })),
            )
            .await?;
        }
        if !machine.scopes.is_empty() {
            call(
                &client,
                iam_url,
                reqwest::Method::POST,
                &format!("/v0/principals/{principal_id}/scopes"),
                Some(json!({ "grant": machine.scopes, "revoke": [] })),
            )
            .await?;
        }
        // The API key: reused from the state file while it still exchanges
        // (the token exchange below is the verification). A refused or
        // missing key is replaced — the new key is created, proven and
        // persisted BEFORE the old one is revoked, so the machine never
        // stands without a working key; a revocation failure is a warning,
        // never a state loss. The one window this cannot close: an
        // interruption between the key creation and the state persist
        // orphans the new key (there is no list route to recover it) — the
        // error names the orphaned key id so an operator can revoke it.
        let stored = state
            .machines
            .get(&machine.name)
            .filter(|entry| entry.principal_id == principal_id)
            .map(|entry| (entry.api_key.clone(), entry.api_key_id));
        let mut token = None;
        let mut api_key = None;
        let mut api_key_id = None;
        let mut replaced: Option<Option<Uuid>> = None;
        if let Some((stored, stored_id)) = stored {
            match exchange(
                &reqwest::Client::new(),
                iam_url,
                &None,
                &None,
                &Some(stored.clone()),
            )
            .await
            {
                Ok(fresh) => {
                    api_key = Some(stored);
                    api_key_id = stored_id;
                    token = Some(fresh);
                }
                Err(_) => {
                    eprintln!(
                        "the stored API key of `{}` no longer exchanges; minting a fresh one",
                        machine.name
                    );
                    replaced = Some(stored_id);
                }
            }
        }
        if api_key.is_none() {
            let value = call(
                &client,
                iam_url,
                reqwest::Method::POST,
                "/v0/api-keys",
                Some(json!({ "principal_id": principal_id, "name": "stack-bootstrap" })),
            )
            .await?;
            api_key = Some(
                value["plaintext"]
                    .as_str()
                    .ok_or_else(|| format!("the API key of `{}` came back empty", machine.name))?
                    .to_string(),
            );
            api_key_id = Some(
                value["id"]
                    .as_str()
                    .ok_or_else(|| {
                        format!("the API key of `{}` came back without an id", machine.name)
                    })?
                    .parse::<Uuid>()
                    .map_err(|e| format!("the API key of `{}` has a bad id: {e}", machine.name))?,
            );
        }
        let api_key = api_key.expect("the api key is set by now");
        let token = match token {
            Some(token) => token,
            None => {
                exchange(
                    &reqwest::Client::new(),
                    iam_url,
                    &None,
                    &None,
                    &Some(api_key.clone()),
                )
                .await?
            }
        };
        state.machines.insert(
            machine.name.clone(),
            MachineState {
                principal_id,
                api_key_id,
                api_key,
            },
        );
        // Persist after EVERY machine, so an interruption or a later
        // failure never loses the keys already replaced.
        let state_raw = serde_json::to_string_pretty(&state)
            .map_err(|e| format!("the bootstrap state does not serialize: {e}"))?;
        if let Err(error) = write_secret_file(state_file, &format!("{state_raw}\n")) {
            let orphan = api_key_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            return Err(format!(
                "failed to persist the bootstrap state after minting a key for `{}`: {error} — the fresh key {orphan} is orphaned (no list route can recover it); revoke it by id and re-run",
                machine.name
            )
            .into());
        }
        // The old key is revoked only now: the new one is proven and
        // persisted. A key whose id the state never recorded (written
        // before api_key_id existed) cannot be revoked — it is abandoned,
        // never used again.
        if let Some(old_id) = replaced.flatten()
            && let Err(error) = call(
                &client,
                iam_url,
                reqwest::Method::POST,
                &format!("/v0/api-keys/{old_id}/revoke"),
                None,
            )
            .await
        {
            eprintln!(
                "warning: the old API key {old_id} of `{}` could not be revoked: {error}",
                machine.name
            );
        }
        let env_file = env_dir.join(
            machine
                .file
                .clone()
                .unwrap_or_else(|| format!("{}.token.env", machine.name)),
        );
        let mut content = String::from(
            "# Written by `aioverload-iam-cli stack-bootstrap` — re-run the identities\n# phase to rotate (this stack's tokens live 12h). A secret file.\n",
        );
        for var in &machine.tokens {
            content.push_str(&format!("{var}={token}\n"));
        }
        write_secret_file(&env_file, &content)?;
        summaries.push(MachineSummary {
            name: machine.name.clone(),
            principal_id,
            created,
            env_file,
        });
    }
    // The day-one admin's delegation scopes: the admin bootstrap grants the
    // org-admin role alone, and iam's strict-subset rule refuses a
    // delegation from a principal holding no scopes — without this grant
    // the human's assign-to-agent journey (the factory path) cannot start.
    // Idempotent like the machine grants (`ON CONFLICT DO NOTHING`).
    if !machines.admin_scopes.is_empty() {
        let admin_id = principals
            .iter()
            .find(|principal| {
                principal["name"].as_str() == Some(admin_username)
                    && principal["kind"].as_str() == Some("human")
            })
            .and_then(|principal| principal["id"].as_str())
            .ok_or_else(|| {
                format!("the admin principal `{admin_username}` is not in the principals list")
            })?
            .parse::<Uuid>()
            .map_err(|e| format!("the admin principal `{admin_username}` has a bad id: {e}"))?;
        call(
            &client,
            iam_url,
            reqwest::Method::POST,
            &format!("/v0/principals/{admin_id}/scopes"),
            Some(json!({ "grant": machines.admin_scopes, "revoke": [] })),
        )
        .await?;
    }
    // The artifacts bucket: SeaweedFS answers the plain S3 PUT; an existing
    // bucket (409) is the idempotent case.
    let (status, _body) = call_with_status(
        &reqwest::Client::new(),
        s3_endpoint,
        reqwest::Method::PUT,
        &format!("/{s3_bucket}"),
        None,
    )
    .await?;
    if !status.is_success() && status != reqwest::StatusCode::CONFLICT {
        return Err(format!("the bucket `{s3_bucket}` creation failed: {status}").into());
    }
    Ok(summaries)
}

/// The definitions phase: publishes every committed definition JSON of the
/// directory, comparing content on the idempotent 409.
async fn bootstrap_definitions(
    iam_url: &str,
    admin_username: &str,
    admin_password_file: &std::path::Path,
    workflows_url: &str,
    definitions_dir: &std::path::Path,
) -> SharedResult<Vec<DefinitionSummary>> {
    let client = admin_session(iam_url, admin_username, admin_password_file).await?;
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(definitions_dir)
        .map_err(|e| format!("failed to read `{}`: {e}", definitions_dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no definition JSON under `{}`", definitions_dir.display()).into());
    }
    let mut summaries = Vec::new();
    for path in paths {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
        let definition: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("`{}` is malformed: {e}", path.display()))?;
        let name = definition["name"]
            .as_str()
            .ok_or_else(|| format!("`{}` carries no definition name", path.display()))?
            .to_string();
        let version = definition["version"]
            .as_u64()
            .ok_or_else(|| format!("`{}` carries no definition version", path.display()))?;
        let (status, body) = call_with_status(
            &client,
            workflows_url,
            reqwest::Method::POST,
            "/v0/definitions",
            Some(json!({ "definition": definition })),
        )
        .await?;
        if status.is_success() {
            summaries.push(DefinitionSummary {
                name,
                version,
                published: true,
            });
            continue;
        }
        if status != reqwest::StatusCode::CONFLICT {
            let message = body["error"].as_str().unwrap_or("").to_string();
            return Err(format!(
                "the publish of `{name}` version {version} failed: {status} {message}"
            )
            .into());
        }
        // Already published: the content must be identical — a definition
        // change is a new version, never an overwrite.
        let record = call(
            &client,
            workflows_url,
            reqwest::Method::GET,
            &format!("/v0/definitions/{name}/{version}"),
            None,
        )
        .await?;
        if canonical_json(&record["definition"]) != canonical_json(&definition) {
            return Err(format!(
                "definition `{name}` version {version} is already published with DIFFERENT content; a definition change is a new version"
            )
            .into());
        }
        summaries.push(DefinitionSummary {
            name,
            version,
            published: false,
        });
    }
    Ok(summaries)
}

/// A canonical form of one JSON value — object keys sorted recursively —
/// so two semantically identical definitions compare equal regardless of
/// key order.
fn canonical_json(value: &Value) -> String {
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                Value::Object(
                    keys.into_iter()
                        .map(|key| (key.clone(), sort(&map[key])))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort(value)).unwrap_or_default()
}

/// Routes the stack bootstrap phases and prints the secret-free summary.
async fn run_stack_bootstrap(phase: &BootstrapPhase) -> SharedResult<()> {
    match phase {
        BootstrapPhase::Identities {
            iam_url,
            admin_username,
            admin_password_file,
            machines_file,
            state_file,
            env_dir,
            s3_endpoint,
            s3_bucket,
        } => {
            let summaries = bootstrap_identities(
                iam_url,
                admin_username,
                admin_password_file,
                machines_file,
                state_file,
                env_dir,
                s3_endpoint,
                s3_bucket,
            )
            .await?;
            for summary in summaries {
                println!(
                    "machine `{}` ({}): principal {}, token env file {}",
                    summary.name,
                    if summary.created { "created" } else { "reused" },
                    summary.principal_id,
                    summary.env_file.display()
                );
            }
            println!("the artifacts bucket `{s3_bucket}` is ready");
            println!(
                "the bootstrap state (machine API keys, a secret) is at {}",
                state_file.display()
            );
            Ok(())
        }
        BootstrapPhase::Definitions {
            iam_url,
            admin_username,
            admin_password_file,
            workflows_url,
            definitions_dir,
        } => {
            let summaries = bootstrap_definitions(
                iam_url,
                admin_username,
                admin_password_file,
                workflows_url,
                definitions_dir,
            )
            .await?;
            for summary in summaries {
                println!(
                    "definition `{}` version {} {}",
                    summary.name,
                    summary.version,
                    if summary.published {
                        "published"
                    } else {
                        "already published (identical)"
                    }
                );
            }
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(error) = run_cli(cli).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

/// The main body, separated for the exit path.
async fn run_cli(cli: Cli) -> SharedResult<()> {
    let _guard = aioverload_shared::init("iam-cli", &cli.common)?;
    // The operator bootstrap commands are offline: no sign-in, no server.
    if matches!(
        cli.command,
        Command::OperatorInit { .. } | Command::OperatorPush { .. }
    ) {
        return run_operator(&cli.command).await;
    }
    // The key ceremony is offline too: key material never transits a server.
    if let Command::TokenKeygen { out, force } = &cli.command {
        return token_keygen(out, *force);
    }
    // The stack bootstrap signs in with the admin password file, not the
    // top-level credentials.
    if let Command::StackBootstrap { phase } = &cli.command {
        return run_stack_bootstrap(phase).await;
    }
    let session = Arc::new(Session::login(&cli).await?);
    run(&session, &cli.command).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use tokio::net::TcpListener;

    /// Everything a test can fail with.
    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    /// Parses the CLI without running it (the test seam).
    fn parse(argv: &[&str]) -> SharedResult<Cli> {
        Cli::try_parse_from(std::iter::once("aioverload-iam-cli").chain(argv.iter().copied()))
            .map_err(|error| format!("invalid arguments: {error}").into())
    }

    #[test]
    fn the_fourteen_operations_parse() -> SharedResult<()> {
        let cases: [(&[&str], &str); 14] = [
            (&["login"], "login"),
            (&["principals-list"], "principals-list"),
            (
                &["principals-create", "--kind", "machine", "--name", "svc"],
                "principals-create",
            ),
            (
                &["principals-get", "0192c0de-0000-7000-8000-000000000000"],
                "principals-get",
            ),
            (
                &[
                    "principals-roles",
                    "0192c0de-0000-7000-8000-000000000000",
                    "--grant",
                    "org-admin",
                ],
                "principals-roles",
            ),
            (
                &[
                    "api-keys-create",
                    "--principal-id",
                    "0192c0de-0000-7000-8000-000000000000",
                    "--name",
                    "ci",
                ],
                "api-keys-create",
            ),
            (
                &[
                    "delegations-create",
                    "--agent-name",
                    "bot",
                    "--scopes",
                    "events.sandbox,events.agent",
                ],
                "delegations-create",
            ),
            (&["nats-credentials"], "nats-credentials"),
            (&["audit", "--kind", "deny", "--limit", "5"], "audit"),
            (&["envs-list"], "envs-list"),
            (&["operator-init", "--out", "/tmp/op"], "operator-init"),
            (
                &["operator-push", "--config", "/tmp/op/iam-operator.toml"],
                "operator-push",
            ),
            (
                &["token-keygen", "--out", "/tmp/op/iam-signing.env"],
                "token-keygen",
            ),
            (
                &[
                    "stack-bootstrap",
                    "identities",
                    "--admin-password-file",
                    "/tmp/op/admin-password",
                    "--machines-file",
                    "/tmp/op/machines.json",
                    "--state-file",
                    "/tmp/op/state.json",
                    "--env-dir",
                    "/tmp/op/env",
                    "--s3-endpoint",
                    "http://seaweedfs:8333",
                    "--s3-bucket",
                    "artifacts",
                ],
                "stack-bootstrap identities",
            ),
        ];
        for (argv, expected) in cases {
            let cli = parse(argv)?;
            let rendered = match &cli.command {
                Command::Login => "login".to_string(),
                Command::PrincipalsList => "principals-list".to_string(),
                Command::PrincipalsCreate { .. } => "principals-create".to_string(),
                Command::PrincipalsGet { .. } => "principals-get".to_string(),
                Command::PrincipalsRoles { .. } => "principals-roles".to_string(),
                Command::ApiKeysCreate { .. } => "api-keys-create".to_string(),
                Command::DelegationsCreate { .. } => "delegations-create".to_string(),
                Command::NatsCredentials { .. } => "nats-credentials".to_string(),
                Command::Audit { .. } => "audit".to_string(),
                Command::EnvsList => "envs-list".to_string(),
                Command::OperatorInit { .. } => "operator-init".to_string(),
                Command::OperatorPush { .. } => "operator-push".to_string(),
                Command::TokenKeygen { .. } => "token-keygen".to_string(),
                Command::StackBootstrap { phase } => match phase {
                    BootstrapPhase::Identities { .. } => "stack-bootstrap identities".to_string(),
                    BootstrapPhase::Definitions { .. } => "stack-bootstrap definitions".to_string(),
                },
            };
            assert_eq!(rendered, expected, "the subcommand parses");
        }
        let cli = parse(&[
            "stack-bootstrap",
            "definitions",
            "--admin-password-file",
            "/tmp/op/admin-password",
            "--workflows-url",
            "http://workflows:8903",
            "--definitions-dir",
            "/tmp/op/definitions",
        ])?;
        assert!(matches!(
            cli.command,
            Command::StackBootstrap {
                phase: BootstrapPhase::Definitions { .. }
            }
        ));
        Ok(())
    }

    #[test]
    fn the_operator_file_section_debug_redacts_the_seeds() {
        let section = OperatorFileSection {
            url: "nats://bus:4222".to_string(),
            account_public_key: "APUBLIC".to_string(),
            account_signing_seed: "SA-SIGNING-SECRET".to_string(),
            operator_seed: "SO-OPERATOR-SECRET".to_string(),
            sys_account_seed: "SA-SYS-SECRET".to_string(),
        };
        let debug = format!("{section:?}");
        assert!(debug.contains("nats://bus:4222"), "{debug}");
        assert!(debug.contains("APUBLIC"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        for secret in ["SA-SIGNING-SECRET", "SO-OPERATOR-SECRET", "SA-SYS-SECRET"] {
            assert!(!debug.contains(secret), "the Debug must redact: {debug}");
        }
    }

    #[tokio::test]
    async fn operator_init_writes_the_bootstrap_files() -> TestResult {
        let out = std::env::temp_dir().join(format!("iam-operator-init-{}", Uuid::now_v7()));
        let cli = parse(&[
            "operator-init",
            "--out",
            out.to_str().expect("a utf-8 temp path"),
            "--nats-url",
            "nats://bus:4222",
        ])?;
        run_operator(&cli.command).await?;

        let server = std::fs::read_to_string(out.join("nats-server.conf"))?;
        assert!(server.contains("operator:"), "{server}");
        assert!(server.contains("system_account:"), "{server}");
        assert!(server.contains("type: full"), "{server}");
        let iam = std::fs::read_to_string(out.join("iam-operator.toml"))?;
        assert!(iam.contains("[operator]"), "{iam}");
        assert!(iam.contains("nats://bus:4222"), "{iam}");
        assert!(iam.contains("account_signing_seed"), "{iam}");
        // The resolver seed file is named after the SYS account and holds a JWT.
        let resolver = std::fs::read_dir(out.join("resolver"))?
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        assert_eq!(resolver.len(), 1, "exactly the SYS account seed file");
        let jwt = std::fs::read_to_string(resolver[0].path())?;
        assert_eq!(
            jwt.split('.').count(),
            3,
            "the seed file holds the SYS account JWT"
        );
        // The server config carries no seed; the custody file is the secret mount.
        assert!(!server.contains("seed"), "{server}");

        std::fs::remove_dir_all(&out).ok();
        Ok(())
    }

    #[test]
    fn flags_and_defaults() -> SharedResult<()> {
        let cli = parse(&["--server-url", "http://iam:9000", "principals-list"])?;
        assert_eq!(cli.server_url, "http://iam:9000");
        assert_eq!(cli.sandbox_url, DEFAULT_SANDBOX_URL);
        assert!(cli.token.is_none());

        let cli = parse(&["--token", "v4.public.t", "audit"])?;
        assert_eq!(cli.token.as_deref(), Some("v4.public.t"));

        let cli = parse(&[
            "--username",
            "admin",
            "--password",
            "pw",
            "delegations-create",
            "--agent-name",
            "bot",
            "--scopes",
            "a,b",
        ])?;
        assert_eq!(cli.username.as_deref(), Some("admin"));
        let Command::DelegationsCreate {
            agent_name,
            scopes,
            ttl_seconds,
        } = &cli.command
        else {
            panic!("expected delegations-create");
        };
        assert_eq!(agent_name, "bot");
        assert_eq!(scopes, &["a".to_string(), "b".to_string()]);
        assert!(ttl_seconds.is_none());

        assert!(parse(&["principals-list", "--nonsense"]).is_err());
        assert!(parse(&[]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn login_list_and_audit_flow_against_a_stub() -> TestResult {
        // Start the stub and remember its address.
        let app = axum::Router::new()
            .route(
                "/v0/tokens/exchange",
                post(|| async {
                    axum::Json(json!({ "token": "v4.public.stub", "principal_id": "0192c0de-0000-7000-8000-000000000000", "kind": "human", "scopes": [] }))
                }),
            )
            .route(
                "/v0/principals",
                get(|| async {
                    axum::Json(json!([
                        { "id": "0192c0de-0000-7000-8000-000000000000", "kind": "human", "name": "admin", "disabled": false, "created_at": "2026-11-30T00:00:00Z" }
                    ]))
                }),
            )
            .route(
                "/v0/audit",
                get(|| async {
                    axum::Json(json!({ "entries": [
                        { "id": "0192c0de-0000-7000-8000-000000000001", "occurred_at": "2026-11-30T00:00:00Z", "kind": "allow", "action": "iam.principal.list", "resource": "Principal::all", "principal_id": null, "reason": null, "source": "iam-service", "context": {} }
                    ] }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}");
        let cli = parse(&[
            "--server-url",
            &base,
            "--username",
            "admin",
            "--password",
            "pw",
            "principals-list",
        ])?;
        let session = Session::login(&cli).await?;
        run(&session, &cli.command).await?;

        let cli = parse(&[
            "--server-url",
            &base,
            "--username",
            "admin",
            "--password",
            "pw",
            "audit",
            "--kind",
            "allow",
        ])?;
        run(&session, &cli.command).await?;

        // A failing call surfaces the server's error message.
        let error = call(
            &reqwest::Client::new(),
            &base,
            reqwest::Method::GET,
            "/v0/nope",
            None,
        )
        .await
        .expect_err("the stub has no /v0/nope");
        assert!(
            error.to_string().contains("/v0/nope"),
            "the error names the route: {error}"
        );
        Ok(())
    }

    #[test]
    fn token_keygen_writes_once_and_refuses_to_overwrite() -> TestResult {
        let dir = std::env::temp_dir().join(format!("iam-cli-keygen-{}", Uuid::now_v7()));
        let out = dir.join("iam-signing.env");
        token_keygen(&out, false)?;
        let content = std::fs::read_to_string(&out)?;
        let seed = content
            .lines()
            .find_map(|line| line.strip_prefix("IAM_TOKEN__SIGNING_KEY="))
            .expect("the seed line");
        let public = content
            .lines()
            .find_map(|line| line.strip_prefix("IAM_TOKEN__SIGNING_PUBLIC_KEY="))
            .expect("the public line");
        // the pair is a real, consistent authority
        let authority = aioverload_iam::token::TokenAuthority::from_config(seed, public)?;
        let (seed2, public2) = authority.to_config();
        assert_eq!((seed.to_string(), public.to_string()), (seed2, public2));
        // the refusal protects the existing key; --force is the rotation
        assert!(token_keygen(&out, false).is_err());
        token_keygen(&out, true)?;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    /// The shared state of the bootstrap stub: an IAM + workflows + S3
    /// facade counting the mutations, so the idempotence assertions read
    /// the counters, not the logs.
    #[derive(Default)]
    struct BootstrapStub {
        /// The machine principals, as (id, name).
        principals: Vec<(String, String)>,
        /// The API keys, as (id, plaintext, principal_id).
        api_keys: Vec<(String, String, String)>,
        /// Keys the exchange refuses (a revoked key).
        refused_keys: Vec<String>,
        /// The ids revoked through POST /v0/api-keys/{id}/revoke.
        revoked_ids: Vec<String>,
        /// The scope grants, as (principal_id, granted scopes).
        scope_grants: Vec<(String, Vec<String>)>,
        /// The published definitions.
        definitions: Vec<Value>,
        /// POST /v0/principals calls.
        principal_creates: usize,
        /// POST /v0/api-keys calls.
        key_creates: usize,
        /// PUT /<bucket> calls.
        bucket_puts: usize,
    }

    /// The admin human's id in the bootstrap stub (the principals list
    /// carries it beside the machines, like the real iam).
    const STUB_ADMIN_ID: &str = "0192c0de-0000-7000-8000-00000000adad";

    /// Serves the bootstrap stub on an ephemeral port.
    async fn serve_bootstrap_stub(
        stub: std::sync::Arc<std::sync::Mutex<BootstrapStub>>,
    ) -> TestResult<String> {
        use axum::extract::{Path, State};
        use axum::http::StatusCode;

        async fn exchange(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            axum::Json(body): axum::Json<Value>,
        ) -> Result<axum::Json<Value>, (StatusCode, axum::Json<Value>)> {
            let stub = stub.lock().expect("the stub mutex");
            if let Some(key) = body["api_key"].as_str() {
                if stub.refused_keys.iter().any(|refused| refused == key) {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        axum::Json(json!({ "error": "the API key is revoked" })),
                    ));
                }
                if !stub.api_keys.iter().any(|(_, plain, _)| plain == key) {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        axum::Json(json!({ "error": "unknown API key" })),
                    ));
                }
                return Ok(axum::Json(
                    json!({ "token": format!("v4.public.token-for-{key}") }),
                ));
            }
            if body["username"].as_str() == Some("admin")
                && body["password"].as_str() == Some("the-admin-password")
            {
                return Ok(axum::Json(json!({ "token": "v4.public.admin" })));
            }
            Err((
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "error": "bad credentials" })),
            ))
        }

        async fn list_principals(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
        ) -> axum::Json<Value> {
            let stub = stub.lock().expect("the stub mutex");
            let mut list = vec![
                json!({ "id": STUB_ADMIN_ID, "kind": "human", "name": "admin", "disabled": false }),
            ];
            list.extend(stub.principals.iter().map(|(id, name)| {
                json!({ "id": id, "kind": "machine", "name": name, "disabled": false })
            }));
            axum::Json(json!(list))
        }

        async fn create_principal(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            axum::Json(body): axum::Json<Value>,
        ) -> axum::Json<Value> {
            let mut stub = stub.lock().expect("the stub mutex");
            stub.principal_creates += 1;
            let id = format!("0192c0de-0000-7000-8000-{:012}", stub.principal_creates);
            stub.principals.push((
                id.clone(),
                body["name"].as_str().expect("a name").to_string(),
            ));
            axum::Json(json!({ "id": id }))
        }

        async fn grant(
            State(_stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            axum::Json(_body): axum::Json<Value>,
        ) -> axum::Json<Value> {
            axum::Json(json!({ "ok": true }))
        }

        async fn grant_scopes(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            Path(id): Path<String>,
            axum::Json(body): axum::Json<Value>,
        ) -> axum::Json<Value> {
            let granted: Vec<String> = body["grant"]
                .as_array()
                .map(|scopes| {
                    scopes
                        .iter()
                        .filter_map(|scope| scope.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            stub.lock()
                .expect("the stub mutex")
                .scope_grants
                .push((id, granted));
            axum::Json(json!({ "ok": true }))
        }

        async fn create_key(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            axum::Json(body): axum::Json<Value>,
        ) -> axum::Json<Value> {
            let mut stub = stub.lock().expect("the stub mutex");
            stub.key_creates += 1;
            let id = format!("0192c0de-1111-7000-8000-{:012}", stub.key_creates);
            let plaintext = format!("ak-{}", stub.key_creates);
            stub.api_keys.push((
                id.clone(),
                plaintext.clone(),
                body["principal_id"].as_str().expect("an id").to_string(),
            ));
            axum::Json(json!({ "id": id, "plaintext": plaintext }))
        }

        async fn revoke_key(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            Path(id): Path<String>,
        ) -> axum::Json<Value> {
            stub.lock().expect("the stub mutex").revoked_ids.push(id);
            axum::Json(json!({ "ok": true }))
        }

        async fn create_bucket(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
        ) -> (StatusCode, &'static str) {
            let mut stub = stub.lock().expect("the stub mutex");
            stub.bucket_puts += 1;
            if stub.bucket_puts > 1 {
                // SeaweedFS answers an existing bucket with a non-JSON 409
                return (
                    StatusCode::CONFLICT,
                    "<Error><Code>BucketAlreadyOwnedByYou</Code></Error>",
                );
            }
            (StatusCode::OK, "")
        }

        async fn publish_definition(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            axum::Json(body): axum::Json<Value>,
        ) -> Result<(StatusCode, axum::Json<Value>), (StatusCode, axum::Json<Value>)> {
            let mut stub = stub.lock().expect("the stub mutex");
            let definition = body["definition"].clone();
            let name = definition["name"].as_str().expect("a name").to_string();
            let version = definition["version"].as_u64().expect("a version");
            if stub.definitions.iter().any(|existing| {
                existing["name"].as_str() == Some(name.as_str())
                    && existing["version"].as_u64() == Some(version)
            }) {
                return Err((
                    StatusCode::CONFLICT,
                    axum::Json(
                        json!({ "error": format!("definition `{name}` version {version} is already published") }),
                    ),
                ));
            }
            stub.definitions.push(definition.clone());
            Ok((
                StatusCode::CREATED,
                axum::Json(json!({ "name": name, "version": version, "sha256": "ab" })),
            ))
        }

        async fn read_definition(
            State(stub): State<std::sync::Arc<std::sync::Mutex<BootstrapStub>>>,
            Path((name, version)): Path<(String, u32)>,
        ) -> Result<axum::Json<Value>, (StatusCode, axum::Json<Value>)> {
            let stub = stub.lock().expect("the stub mutex");
            match stub.definitions.iter().find(|existing| {
                existing["name"].as_str() == Some(name.as_str())
                    && existing["version"].as_u64() == Some(u64::from(version))
            }) {
                Some(definition) => Ok(axum::Json(json!({
                    "name": name,
                    "version": version,
                    "sha256": "ab",
                    "definition": definition,
                    "published_at": "2026-12-09T00:00:00Z",
                }))),
                None => Err((
                    StatusCode::NOT_FOUND,
                    axum::Json(json!({ "error": "no such definition" })),
                )),
            }
        }

        let app = axum::Router::new()
            .route("/v0/tokens/exchange", post(exchange))
            .route(
                "/v0/principals",
                get(list_principals).post(create_principal),
            )
            .route("/v0/principals/{id}/roles", post(grant))
            .route("/v0/principals/{id}/scopes", post(grant_scopes))
            .route("/v0/api-keys", post(create_key))
            .route("/v0/api-keys/{id}/revoke", post(revoke_key))
            .route("/artifacts", axum::routing::put(create_bucket))
            .route("/v0/definitions", post(publish_definition))
            .route("/v0/definitions/{name}/{version}", get(read_definition))
            .with_state(stub);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(format!("http://{addr}"))
    }

    /// Writes the bootstrap's input files into a fresh temp dir and returns
    /// it: the admin password, the machines file and one definition.
    fn bootstrap_fixture() -> TestResult<std::path::PathBuf> {
        let dir = std::env::temp_dir().join(format!("iam-cli-bootstrap-{}", Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("env"))?;
        std::fs::create_dir_all(dir.join("definitions"))?;
        std::fs::write(dir.join("admin-password"), "the-admin-password\n")?;
        std::fs::write(
            dir.join("machines.json"),
            serde_json::to_string(&json!({
                "admin_scopes": ["events.agent", "events.run"],
                "machines": [
                    { "name": "workitems-service", "scopes": ["events.sandbox"], "roles": ["delegation-reader"], "tokens": ["WORKITEMS_IAM__SERVICE_TOKEN"] },
                    { "name": "github-connector", "scopes": ["events.sandbox"], "roles": [], "tokens": ["GITHUB_CONNECTOR_IAM__SERVICE_TOKEN"], "file": "github-connector-service.token.env" },
                    { "name": "launcher-service", "scopes": ["events.agent", "events.run"], "roles": [], "tokens": ["LAUNCHER_SANDBOX__SERVICE_TOKEN", "LAUNCHER_HARNESS_API__SERVICE_TOKEN"] },
                ]
            }))?,
        )?;
        std::fs::write(
            dir.join("definitions").join("story-refinement.json"),
            serde_json::to_string(&json!({
                "name": "story-refinement",
                "version": 1,
                "deadline_secs": null,
                "steps": [],
            }))?,
        )?;
        Ok(dir)
    }

    #[tokio::test]
    async fn the_bootstrap_is_idempotent_rotates_and_stays_secret_free() -> TestResult {
        let stub = std::sync::Arc::new(std::sync::Mutex::new(BootstrapStub::default()));
        let base = serve_bootstrap_stub(stub.clone()).await?;
        let dir = bootstrap_fixture()?;
        let machines = dir.join("machines.json");
        let state = dir.join("state.json");
        let env_dir = dir.join("env");
        let password_file = dir.join("admin-password");

        // First run: everything is created.
        let summaries = bootstrap_identities(
            &base,
            "admin",
            &password_file,
            &machines,
            &state,
            &env_dir,
            &base,
            "artifacts",
        )
        .await?;
        assert_eq!(summaries.len(), 3);
        assert!(summaries.iter().all(|summary| summary.created));
        {
            let stub = stub.lock().expect("the stub mutex");
            assert_eq!(stub.principal_creates, 3);
            assert_eq!(stub.key_creates, 3);
            assert_eq!(stub.bucket_puts, 1);
            // the day-one admin's delegation scopes are granted (the
            // factory journey's strict-subset precondition)
            assert!(
                stub.scope_grants.contains(&(
                    STUB_ADMIN_ID.to_string(),
                    vec!["events.agent".to_string(), "events.run".to_string()]
                )),
                "the admin delegation scopes are granted: {:?}",
                stub.scope_grants
            );
        }
        let workitems_env = std::fs::read_to_string(env_dir.join("workitems-service.token.env"))?;
        assert!(workitems_env.contains("WORKITEMS_IAM__SERVICE_TOKEN=v4.public.token-for-ak-1"));
        // the `file` override lands the token in the compose-named file
        let connector_env =
            std::fs::read_to_string(env_dir.join("github-connector-service.token.env"))?;
        assert!(
            connector_env.contains("GITHUB_CONNECTOR_IAM__SERVICE_TOKEN=v4.public.token-for-ak-2")
        );
        assert!(!env_dir.join("github-connector.token.env").exists());
        let launcher_env = std::fs::read_to_string(env_dir.join("launcher-service.token.env"))?;
        assert!(launcher_env.contains("LAUNCHER_SANDBOX__SERVICE_TOKEN=v4.public.token-for-ak-3"));
        assert!(
            launcher_env.contains("LAUNCHER_HARNESS_API__SERVICE_TOKEN=v4.public.token-for-ak-3")
        );

        // Second run: the principals and keys are reused, the tokens are
        // the same (the keys still exchange) — no duplicate anything.
        let summaries = bootstrap_identities(
            &base,
            "admin",
            &password_file,
            &machines,
            &state,
            &env_dir,
            &base,
            "artifacts",
        )
        .await?;
        assert!(summaries.iter().all(|summary| !summary.created));
        {
            let stub = stub.lock().expect("the stub mutex");
            assert_eq!(stub.principal_creates, 3, "no duplicate principal");
            assert_eq!(stub.key_creates, 3, "no duplicate API key");
            assert_eq!(stub.bucket_puts, 2, "the bucket PUT is idempotent");
            assert_eq!(
                stub.scope_grants
                    .iter()
                    .filter(|(id, _)| id == STUB_ADMIN_ID)
                    .count(),
                2,
                "the admin scope grant re-runs idempotently"
            );
        }

        // A revoked key is replaced, never duplicated: the env file gains
        // the fresh token and the state file the fresh key.
        stub.lock()
            .expect("the stub mutex")
            .refused_keys
            .push("ak-1".to_string());
        bootstrap_identities(
            &base,
            "admin",
            &password_file,
            &machines,
            &state,
            &env_dir,
            &base,
            "artifacts",
        )
        .await?;
        {
            let stub = stub.lock().expect("the stub mutex");
            assert_eq!(stub.key_creates, 4, "only the refused key is replaced");
            // the old key is revoked by id AFTER the new one is persisted
            assert_eq!(
                stub.revoked_ids,
                vec!["0192c0de-1111-7000-8000-000000000001".to_string()],
                "the refused key is revoked by its recorded id"
            );
        }
        let workitems_env = std::fs::read_to_string(env_dir.join("workitems-service.token.env"))?;
        assert!(workitems_env.contains("WORKITEMS_IAM__SERVICE_TOKEN=v4.public.token-for-ak-4"));
        // the state persists the NEW key id beside the plaintext
        let state_raw = std::fs::read_to_string(&state)?;
        assert!(state_raw.contains("ak-4"));
        assert!(
            state_raw.contains("0192c0de-1111-7000-8000-000000000004"),
            "the new key id is persisted: {state_raw}"
        );
        for secret in [
            "ak-1",
            "ak-2",
            "ak-3",
            "ak-4",
            "v4.public.token-for",
            "the-admin-password",
        ] {
            assert!(
                !format!("{summaries:?}").contains(secret),
                "the summary must stay secret-free: {secret}"
            );
        }

        // The definitions phase: publish, then the identical re-run, then
        // the drifted re-run is an error.
        let definitions_dir = dir.join("definitions");
        let published =
            bootstrap_definitions(&base, "admin", &password_file, &base, &definitions_dir).await?;
        assert_eq!(published.len(), 1);
        assert!(published[0].published);
        let again =
            bootstrap_definitions(&base, "admin", &password_file, &base, &definitions_dir).await?;
        assert!(!again[0].published, "the identical re-run is a no-op");
        stub.lock().expect("the stub mutex").definitions[0]["steps"] = json!([{ "id": "drift" }]);
        let error = bootstrap_definitions(&base, "admin", &password_file, &base, &definitions_dir)
            .await
            .expect_err("a drifted definition is an error, never an overwrite");
        assert!(error.to_string().contains("DIFFERENT content"), "{error}");

        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn the_bootstrap_surfaces_a_server_error_without_secrets() -> TestResult {
        // A stub whose exchange always fails: the bootstrap must surface
        // the status, never the password it sent.
        let app = axum::Router::new().route(
            "/v0/tokens/exchange",
            post(|| async {
                (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(json!({ "error": "bad credentials" })),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let dir = bootstrap_fixture()?;
        let error = bootstrap_identities(
            &base,
            "admin",
            &dir.join("admin-password"),
            &dir.join("machines.json"),
            &dir.join("state.json"),
            &dir.join("env"),
            &base,
            "artifacts",
        )
        .await
        .expect_err("the refused exchange fails the bootstrap");
        let message = error.to_string();
        assert!(message.contains("401"), "{message}");
        assert!(
            !message.contains("the-admin-password"),
            "the password never leaks: {message}"
        );
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_state_persist_failure_names_the_orphan_without_the_secret() -> TestResult {
        // The state file exists but is read-only: the persist after the
        // first key minting fails, and the error must name the orphaned
        // key id — never the key plaintext.
        let stub = std::sync::Arc::new(std::sync::Mutex::new(BootstrapStub::default()));
        let base = serve_bootstrap_stub(stub).await?;
        let dir = bootstrap_fixture()?;
        let state = dir.join("state.json");
        std::fs::write(&state, "{\"machines\":{}}\n")?;
        let mut permissions = std::fs::metadata(&state)?.permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&state, permissions)?;
        let error = bootstrap_identities(
            &base,
            "admin",
            &dir.join("admin-password"),
            &dir.join("machines.json"),
            &state,
            &dir.join("env"),
            &base,
            "artifacts",
        )
        .await
        .expect_err("a read-only state file fails the persist");
        let message = error.to_string();
        assert!(message.contains("orphaned"), "{message}");
        assert!(
            message.contains("0192c0de-1111-7000-8000-000000000001"),
            "the orphan key id is named: {message}"
        );
        assert!(
            !message.contains("ak-1"),
            "the key plaintext never leaks: {message}"
        );
        // Windows refuses to remove a read-only file: restore it first.
        let mut permissions = std::fs::metadata(&state)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&state, permissions)?;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }
}
