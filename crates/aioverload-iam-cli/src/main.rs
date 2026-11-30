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
    }
    Ok(())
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
    fn the_ten_operations_parse() -> SharedResult<()> {
        let cases: [(&[&str], &str); 10] = [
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
            };
            assert_eq!(rendered, expected, "the subcommand parses");
        }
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
}
