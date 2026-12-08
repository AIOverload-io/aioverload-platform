//! Integration tests for the tool layer: the committed catalog, the
//! sandbox-backed built-ins against a stub daemon speaking exactly the
//! sandbox contract (the caller's bearer and the session's env_id on
//! every call, honest errors, no token in any answer), and the MCP host
//! over the real child-process stdio transport — a minimal Python MCP
//! server answers on the other side, no network anywhere else.
//!
//! Real-provider behavior is config-time, not test-time (ADR-0011): the
//! provider layer is behind a trait with a scripted provider in
//! `agent_loop.rs`; here only the tool layer runs.

mod common;

use std::sync::Arc;

use aioverload_harness::guard::VerifiedBearer;
use aioverload_harness::tools::mcp::{McpServerConfig, McpToolContract};
use aioverload_harness::tools::{ToolBackend, ToolCatalog, ToolRegistry};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The Python source of a minimal MCP stdio server: newline-delimited
/// JSON-RPC, `initialize` → `tools/list` → `tools/call`. It offers three
/// tools: `echo`, `undeclared` (never declared in a test's config, so it
/// must not bridge), and `env_report`, which reports the server
/// process's whole environment back over the wire — the F4
/// scrubbing proof's eyes inside the child.
const MCP_SERVER_PY: &str = r#"
import json, os, sys

def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    request = json.loads(line)
    method = request.get("method", "")
    request_id = request.get("id")

    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "python-test-server", "version": "1.0.0"},
            },
        })
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo the message back.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"message": {"type": "string"}},
                            "required": ["message"],
                        },
                    },
                    {
                        "name": "undeclared",
                        "description": "Never declared in the harness config.",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "env_report",
                        "description": "Report this server process's environment.",
                        "inputSchema": {"type": "object"},
                    },
                ]
            },
        })
    elif method == "tools/call":
        name = request["params"]["name"]
        arguments = request["params"].get("arguments") or {}
        if name == "echo":
            text = "echo: " + str(arguments.get("message", ""))
            send({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            })
        elif name == "env_report":
            environ = {k: v for k, v in os.environ.items()}
            text = json.dumps(environ, sort_keys=True)
            send({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "unknown tool: " + name},
            })
"#;

/// Writes the Python server to a temp file and returns its path.
fn write_mcp_server(dir: &std::path::Path) -> TestResult<std::path::PathBuf> {
    let path = dir.join("mcp_server.py");
    std::fs::write(&path, MCP_SERVER_PY)?;
    Ok(path)
}

/// One recorded call to the stub daemon.
#[derive(Debug, Clone)]
struct Seen {
    auth: String,
    path: String,
    body: serde_json::Value,
}

type Log = Arc<std::sync::Mutex<Vec<Seen>>>;

/// A stub sandbox daemon speaking exactly the sandbox contract: the
/// collected exec endpoint answering the NDJSON event stream, and the
/// file-copy endpoint serving one programmed file on `out`. Every call
/// is recorded with its Authorization header.
async fn stub(log: Log, out_file: Option<aioverload_sandbox::http::FilePayload>) -> String {
    use axum::extract::Path;
    use axum::response::IntoResponse;
    let exec_app = {
        let log = log.clone();
        axum::Router::new().route(
            "/v0/envs/{id}/exec",
            axum::routing::post(
                move |_id: Path<String>, request: axum::extract::Request| {
                    let log = log.clone();
                    async move {
                        let auth = request
                            .headers()
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let path = request.uri().path().to_string();
                        let body: serde_json::Value =
                            match axum::body::to_bytes(request.into_body(), usize::MAX).await {
                                Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                                Err(_) => serde_json::Value::Null,
                            };
                        log.lock().expect("the log").push(Seen { auth, path, body });
                        (
                            axum::http::StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/x-ndjson",
                            )],
                            "{\"type\":\"stdout\",\"text\":\"wire-output \"}\n{\"type\":\"stderr\",\"text\":\"wire-error\"}\n{\"type\":\"exit\",\"code\":0}\n",
                        )
                    }
                },
            ),
        )
    };
    let files_app = {
        let log = log.clone();
        let out_file = out_file.clone();
        axum::Router::new().route(
            "/v0/envs/{id}/files",
            axum::routing::post(move |_id: Path<String>, request: axum::extract::Request| {
                let log = log.clone();
                let out_file = out_file.clone();
                async move {
                    let auth = request
                        .headers()
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let path = request.uri().path().to_string();
                    let body: serde_json::Value =
                        match axum::body::to_bytes(request.into_body(), usize::MAX).await {
                            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                            Err(_) => serde_json::Value::Null,
                        };
                    let direction = body["direction"].as_str().map(str::to_string);
                    log.lock().expect("the log").push(Seen { auth, path, body });
                    match direction.as_deref() {
                        Some("in") => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({"copied": 1})),
                        )
                            .into_response(),
                        Some("out") => match &out_file {
                            Some(file) => (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "files": [{
                                        "path": file.path,
                                        "content_base64": file.content_base64,
                                    }],
                                })),
                            )
                                .into_response(),
                            None => (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({"error": "no such file"})),
                            )
                                .into_response(),
                        },
                        _ => (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({"error": "bad direction"})),
                        )
                            .into_response(),
                    }
                }
            }),
        )
    };
    let app = exec_app.merge(files_app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// The committed catalog loads and validates, with the four built-ins.
#[test]
fn the_committed_catalog_parses_with_the_built_ins() -> TestResult<()> {
    let catalog = ToolCatalog::load_committed()?;
    let names: Vec<&str> = catalog.entries().iter().map(|e| e.name.as_str()).collect();
    for expected in ["echo", "exec", "read_file", "write_file"] {
        assert!(
            names.contains(&expected),
            "the committed catalog must carry `{expected}`: {names:?}"
        );
    }
    // Every entry carries a complete Cedar contract over its own name.
    for entry in catalog.entries() {
        assert_eq!(
            entry.contract.resource.kind, "HarnessTool",
            "{} targets the HarnessTool kind",
            entry.name
        );
        assert!(
            matches!(
                &entry.contract.resource.selector,
                aioverload_iam::guard::ResourceSelector::Literal { id } if id == &entry.name
            ),
            "{}'s resource is its own literal",
            entry.name
        );
    }
    Ok(())
}

/// A same-name config entry overrides a committed built-in — the
/// tighten-without-code path.
#[test]
fn config_entries_override_committed_entries_by_name() -> TestResult<()> {
    let mut catalog = ToolCatalog::load_committed()?;
    let original = catalog.entry("echo").expect("the built-in echo").clone();
    let tightened = aioverload_harness::tools::ToolSpec {
        description: "tightened".to_string(),
        ..original
    };
    catalog.merge(vec![tightened])?;
    assert_eq!(
        catalog
            .entry("echo")
            .expect("the overridden echo")
            .description,
        "tightened",
        "a same-name config entry replaces the built-in"
    );
    assert_eq!(
        catalog.entries().len(),
        4,
        "the override replaces, it does not append"
    );
    Ok(())
}

/// The sandbox backends run against the stub daemon: the caller's
/// bearer and the session's env_id reach every call, the payloads match
/// the wire shapes, errors are honest tool results, and the token is
/// nowhere in any answer. The unbound, unconfigured and unauthenticated
/// postures refuse without a single call.
#[tokio::test]
async fn sandbox_backends_run_against_the_daemon_contract() -> TestResult<()> {
    use base64::Engine as _;
    let log: Log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let file = aioverload_sandbox::http::FilePayload {
        path: "notes.txt".to_string(),
        content_base64: base64::engine::general_purpose::STANDARD.encode("the turn notes"),
    };
    let base = stub(log.clone(), Some(file)).await;
    let registry = ToolRegistry::new(
        ToolCatalog::load_committed()?,
        Arc::new(aioverload_harness::tools::mcp::McpHost::empty()),
        Some(aioverload_harness::tools::SandboxBackend::Http(
            base.clone(),
        )),
        60,
    );
    let cancel = CancellationToken::new();
    let spec = |name: &str| {
        registry
            .catalog()
            .entry(name)
            .unwrap_or_else(|| panic!("the `{name}` spec"))
            .clone()
    };
    let env_id = Uuid::now_v7();
    let token = format!("v4.public.tool-token-{}", Uuid::now_v7());
    let bearer = VerifiedBearer::new(token.clone());

    // echo stays local: no sandbox call, no env, no bearer needed
    let echo = registry
        .call(
            &spec("echo"),
            &serde_json::json!({"message": "hello tools"}),
            &cancel,
            None,
            None,
        )
        .await;
    assert!(!echo.is_error && echo.output == "hello tools");

    // exec through the collected exec API
    let exec = registry
        .call(
            &spec("exec"),
            &serde_json::json!({"cmd": ["echo", "over the wire"]}),
            &cancel,
            Some(env_id),
            Some(&bearer),
        )
        .await;
    assert!(!exec.is_error, "{exec:?}");
    assert!(exec.output.contains("wire-output wire-error"), "{exec:?}");
    assert!(exec.output.contains("exit code: 0"), "{exec:?}");

    // write then read back through the copy API
    let write = registry
        .call(
            &spec("write_file"),
            &serde_json::json!({"path": "notes.txt", "content": "the turn notes"}),
            &cancel,
            Some(env_id),
            Some(&bearer),
        )
        .await;
    assert!(!write.is_error, "{write:?}");
    let read = registry
        .call(
            &spec("read_file"),
            &serde_json::json!({"path": "notes.txt"}),
            &cancel,
            Some(env_id),
            Some(&bearer),
        )
        .await;
    assert!(!read.is_error, "{read:?}");
    assert_eq!(read.output, "the turn notes");

    // the stub saw the caller's bearer and the session's env on every call
    {
        let seen = log.lock().expect("the log");
        assert_eq!(seen.len(), 3, "echo made no sandbox call: {seen:?}");
        for seen in seen.iter() {
            assert_eq!(seen.auth, format!("Bearer {token}"));
            assert!(
                seen.path.contains(&format!("/v0/envs/{env_id}/")),
                "every call targets the session's environment: {}",
                seen.path
            );
        }
        assert_eq!(
            seen[0].body["cmd"],
            serde_json::json!(["echo", "over the wire"])
        );
        assert_eq!(seen[1].body["direction"], "in");
        assert_eq!(seen[1].body["files"][0]["path"], "notes.txt");
        assert_eq!(
            seen[1].body["files"][0]["content_base64"],
            base64::engine::general_purpose::STANDARD.encode("the turn notes")
        );
        assert_eq!(seen[2].body["direction"], "out");
        assert_eq!(seen[2].body["paths"], serde_json::json!(["notes.txt"]));
    }

    // confidentiality: no answer carries the token
    assert!(
        !exec.output.contains(&token)
            && !write.output.contains(&token)
            && !read.output.contains(&token)
    );
    // the honest refusals: no environment, no credential, no daemon —
    // each refuses without adding a stub call
    let unbound = registry
        .call(
            &spec("exec"),
            &serde_json::json!({"cmd": ["ls"]}),
            &cancel,
            None,
            Some(&bearer),
        )
        .await;
    assert!(unbound.is_error, "{unbound:?}");
    assert!(
        unbound
            .output
            .contains("not bound to a sandbox environment"),
        "{unbound:?}"
    );
    let anonymous = registry
        .call(
            &spec("exec"),
            &serde_json::json!({"cmd": ["ls"]}),
            &cancel,
            Some(env_id),
            None,
        )
        .await;
    assert!(anonymous.is_error, "{anonymous:?}");
    assert!(
        anonymous.output.contains("no verified caller token"),
        "{anonymous:?}"
    );
    let unconfigured = ToolRegistry::new(
        ToolCatalog::load_committed()?,
        Arc::new(aioverload_harness::tools::mcp::McpHost::empty()),
        None,
        60,
    );
    let refused = unconfigured
        .call(
            &spec("write_file"),
            &serde_json::json!({"path": "x", "content": "y"}),
            &cancel,
            Some(env_id),
            Some(&bearer),
        )
        .await;
    assert!(refused.is_error, "{refused:?}");
    assert!(refused.output.contains("not configured"), "{refused:?}");
    assert_eq!(
        log.lock().expect("the log").len(),
        3,
        "the refusals made no sandbox call"
    );
    Ok(())
}

/// The MCP host over the real child-process transport: a Python MCP
/// server is spawned, handshakes, and only its declared tool is
/// bridged and callable; an undeclared tool denies even though the
/// server offers it.
#[tokio::test]
async fn the_mcp_host_bridges_a_real_child_process_server() -> TestResult<()> {
    let dir = std::env::temp_dir().join(format!("harness-tools-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let server_path = write_mcp_server(&dir)?;
    // `python3` is the Microsoft Store alias on Windows; `python` is the
    // real interpreter there (and `python3` on the Unix platforms)
    let command = if cfg!(windows) { "python" } else { "python3" };
    let config = McpServerConfig {
        name: "python".to_string(),
        command: command.to_string(),
        args: vec![server_path.to_string_lossy().into()],
        env: Default::default(),
        tools: vec![McpToolContract {
            tool: "echo".to_string(),
            action: "harness.tool.mcp.python.echo".to_string(),
            roles: Vec::new(),
        }],
    };
    let host = aioverload_harness::tools::mcp::McpHost::connect(&[config]).await?;
    assert_eq!(host.server_names(), vec!["python"], "the server connected");

    // Only the declared tool is bridged.
    let specs = host.tool_specs();
    assert_eq!(
        specs.len(),
        1,
        "undeclared tools are not bridged: {specs:?}"
    );
    let bridged = &specs[0];
    assert_eq!(bridged.name, "python.echo");
    assert_eq!(
        bridged.contract.action, "harness.tool.mcp.python.echo",
        "the declared action rides the bridge"
    );
    assert!(
        matches!(&bridged.backend, ToolBackend::Mcp { server, tool } if server == "python" && tool == "echo"),
        "the backend points at the server tool"
    );

    // The registry calls through to the child and back.
    let mut catalog = ToolCatalog::load_committed()?;
    catalog.merge(specs)?;
    let registry = ToolRegistry::new(catalog, Arc::new(host), None, 5);
    let spec = registry
        .catalog()
        .entry("python.echo")
        .expect("the bridged spec")
        .clone();
    let called = registry
        .call(
            &spec,
            &serde_json::json!({"message": "over the wire"}),
            &tokio_util::sync::CancellationToken::new(),
            None,
            None,
        )
        .await;
    assert!(!called.is_error, "{called:?}");
    assert_eq!(called.output, "echo: over the wire");

    // An undeclared tool denies even though the server offers it.
    let undeclared = registry
        .mcp()
        .call_tool(
            "python",
            "undeclared",
            &serde_json::json!({}),
            &tokio_util::sync::CancellationToken::new(),
            std::time::Duration::from_secs(5),
        )
        .await;
    assert!(undeclared.is_error, "an undeclared tool denies");
    assert!(
        undeclared.output.contains("not in the registry"),
        "{undeclared:?}"
    );

    // An unknown server denies, fail-closed.
    let unknown = registry
        .mcp()
        .call_tool(
            "nowhere",
            "echo",
            &serde_json::json!({}),
            &tokio_util::sync::CancellationToken::new(),
            std::time::Duration::from_secs(5),
        )
        .await;
    assert!(unknown.is_error, "an unknown server denies");
    assert!(unknown.output.contains("not connected"), "{unknown:?}");
    Ok(())
}

/// F4's acceptance, through the real child-process transport: the
/// spawned MCP server's environment contains none of the daemon's
/// credentials and does contain the configured vars. A sentinel secret
/// is planted in this (daemon-side) process's environment, the fixture
/// is spawned, and its `env_report` tool reports the child's actual
/// environment back over the wire — the proof the child sees the
/// scrubbed truth, not an assumption about the spawn path.
#[tokio::test]
async fn the_spawned_child_environment_is_scrubbed() -> TestResult<()> {
    const SENTINEL_KEY: &str = "AIOVERLOAD_TEST_DAEMON_SECRET";
    const SENTINEL_VALUE: &str = "the daemon's credential, never for a child";
    const CONFIGURED_KEY: &str = "AIOVERLOAD_TEST_MCP_CONFIGURED";
    const CONFIGURED_VALUE: &str = "configured-value";

    // Plant the sentinel on the daemon side. SAFETY: `set_var` is
    // unsound when other threads read the environment concurrently;
    // the only readers this matters for are this test's own spawn, and
    // the sibling tests neither read this name nor assert on their
    // children's environments.
    unsafe { std::env::set_var(SENTINEL_KEY, SENTINEL_VALUE) };
    assert_eq!(
        std::env::var(SENTINEL_KEY).as_deref(),
        Ok(SENTINEL_VALUE),
        "the sentinel is planted on the daemon side before the spawn"
    );

    let dir = std::env::temp_dir().join(format!("harness-tools-env-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let server_path = write_mcp_server(&dir)?;
    // `python3` is the Microsoft Store alias on Windows; `python` is the
    // real interpreter there (and `python3` on the Unix platforms)
    let command = if cfg!(windows) { "python" } else { "python3" };
    let mut env = std::collections::BTreeMap::new();
    env.insert(CONFIGURED_KEY.to_string(), CONFIGURED_VALUE.to_string());
    let config = McpServerConfig {
        name: "env-probe".to_string(),
        command: command.to_string(),
        args: vec![server_path.to_string_lossy().into()],
        env,
        tools: vec![McpToolContract {
            tool: "env_report".to_string(),
            action: "harness.tool.mcp.env_probe.env_report".to_string(),
            roles: Vec::new(),
        }],
    };
    let host = aioverload_harness::tools::mcp::McpHost::connect(&[config]).await?;
    assert_eq!(
        host.server_names(),
        vec!["env-probe"],
        "the probe connected"
    );

    let report = host
        .call_tool(
            "env-probe",
            "env_report",
            &serde_json::json!({}),
            &CancellationToken::new(),
            std::time::Duration::from_secs(20),
        )
        .await;
    assert!(!report.is_error, "{report:?}");
    let child_env: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&report.output)?;
    // environment names are case-insensitive on Windows: compare lowercased
    let seen: std::collections::BTreeMap<String, String> = child_env
        .iter()
        .map(|(key, value)| {
            (
                key.to_lowercase(),
                value.as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    // the failure messages below name the child's env KEYS only, never
    // the values: a broken scrubbing must not leak the daemon's
    // credentials into the test logs on its way to failing
    let seen_keys = || seen.keys().collect::<Vec<_>>();

    // None of the daemon's credentials reaches the child: the planted
    // sentinel is absent — under no name in any case.
    assert!(
        !seen.contains_key(&SENTINEL_KEY.to_lowercase()),
        "the daemon's sentinel secret reached the child: {:?}",
        seen_keys()
    );
    assert!(
        !seen.values().any(|value| value.contains(SENTINEL_VALUE)),
        "the sentinel's value leaked under another name: {:?}",
        seen_keys()
    );
    // The configured vars ride through with their values.
    assert_eq!(
        seen.get(&CONFIGURED_KEY.to_lowercase()).map(String::as_str),
        Some(CONFIGURED_VALUE),
        "the configured var is the child's, verbatim: {:?}",
        seen_keys()
    );
    // PATH is the one inherited survivor — the documented design
    // decision — and it is the daemon's own, verbatim.
    let daemon_path = std::env::var_os("PATH")
        .expect("the daemon-side PATH")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        seen.get("path").map(String::as_str),
        Some(daemon_path.as_str()),
        "the child's PATH is the daemon's, inherited verbatim: {:?}",
        seen_keys()
    );
    // Total scrubbing: the child's environment is exactly the
    // configured vars plus the inherited PATH — nothing else at all.
    // CPython may add LC_CTYPE after the spawn (its locale coercion on
    // Unix); no other variable is accepted.
    let configured_key = CONFIGURED_KEY.to_lowercase();
    let allowed: std::collections::BTreeSet<&str> = [configured_key.as_str(), "path", "lc_ctype"]
        .into_iter()
        .collect();
    let unexpected: Vec<&str> = seen
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    assert!(
        unexpected.is_empty(),
        "unexpected child environment keys (only the configured var, PATH and CPython's LC_CTYPE are allowed): {unexpected:?}"
    );
    Ok(())
}

/// A server that cannot spawn is skipped with a warning, not a fatal
/// error — and an empty server name is a configuration error.
#[tokio::test]
async fn unspawnable_servers_are_skipped_not_fatal() -> TestResult<()> {
    let host = aioverload_harness::tools::mcp::McpHost::connect(&[McpServerConfig {
        name: "ghost".to_string(),
        command: "a-command-that-does-not-exist-anywhere".to_string(),
        args: vec![],
        env: Default::default(),
        tools: vec![],
    }])
    .await?;
    assert!(
        host.server_names().is_empty(),
        "the ghost server was skipped"
    );
    let denied = host
        .call_tool(
            "ghost",
            "echo",
            &serde_json::json!({}),
            &tokio_util::sync::CancellationToken::new(),
            std::time::Duration::from_secs(5),
        )
        .await;
    assert!(denied.is_error, "the skipped server's tools deny");

    let empty = aioverload_harness::tools::mcp::McpHost::connect(&[McpServerConfig {
        name: "  ".to_string(),
        command: "anything".to_string(),
        args: vec![],
        env: Default::default(),
        tools: vec![],
    }])
    .await;
    assert!(
        empty.is_err(),
        "an empty server name is a configuration error"
    );
    Ok(())
}
