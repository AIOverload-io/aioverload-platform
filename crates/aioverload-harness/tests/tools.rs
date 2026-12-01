//! Integration tests for the tool layer: the committed catalog, the
//! local backends against a real temp workspace, and the MCP host over
//! the real child-process stdio transport — a minimal Python MCP server
//! answers on the other side, no network anywhere.
//!
//! Real-provider behavior is config-time, not test-time (ADR-0011): the
//! provider layer is behind a trait with a scripted provider in
//! `agent_loop.rs`; here only the tool layer runs.

use std::sync::Arc;

use aioverload_harness::tools::mcp::{McpServerConfig, McpToolContract};
use aioverload_harness::tools::{ToolBackend, ToolCatalog, ToolRegistry};

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The Python source of a minimal MCP stdio server: newline-delimited
/// JSON-RPC, `initialize` → `tools/list` → `tools/call`. It offers two
/// tools, `echo` and `undeclared`; the test's config declares only
/// `echo`, so `undeclared` must not be bridged.
const MCP_SERVER_PY: &str = r#"
import json, sys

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

/// The local backends run against a real temp workspace: the file tools
/// round-trip inside it and refuse paths that escape it, exec reports
/// its exit code honestly, and the echo arg contract holds.
#[tokio::test]
async fn local_backends_run_against_a_real_workspace() -> TestResult<()> {
    let workspace = tempfile_workspace()?;
    let registry = ToolRegistry::new(
        ToolCatalog::load_committed()?,
        Arc::new(aioverload_harness::tools::mcp::McpHost::empty()),
        workspace.clone(),
        5,
    );
    let spec = |name: &str| {
        registry
            .catalog()
            .entry(name)
            .unwrap_or_else(|| panic!("the `{name}` spec"))
            .clone()
    };

    // write then read back
    let write = registry
        .call(
            &spec("write_file"),
            &serde_json::json!({"path": "notes.txt", "content": "the turn notes"}),
        )
        .await;
    assert!(!write.is_error, "{write:?}");
    let back = std::fs::read_to_string(workspace.join("notes.txt"))?;
    assert!(
        back.contains("the turn notes"),
        "the write landed inside the workspace: {back:?}"
    );
    let read = registry
        .call(
            &spec("read_file"),
            &serde_json::json!({"path": "notes.txt"}),
        )
        .await;
    assert!(!read.is_error, "{read:?}");
    assert_eq!(read.output, "the turn notes");

    // confinement: `..` and absolute paths refuse
    let escape = registry
        .call(
            &spec("read_file"),
            &serde_json::json!({"path": "../outside.txt"}),
        )
        .await;
    assert!(escape.is_error, "an escaping path refuses");
    assert!(
        escape.output.contains("escapes the workspace"),
        "{escape:?}"
    );
    // `temp_dir` is absolute on every supported platform, unlike /tmp
    let outside_absolute = std::env::temp_dir().join("harness-absolute.txt");
    let absolute = registry
        .call(
            &spec("write_file"),
            &serde_json::json!({"path": outside_absolute.to_string_lossy(), "content": "no"}),
        )
        .await;
    assert!(absolute.is_error, "an absolute path refuses");
    assert!(
        absolute.output.contains("is absolute"),
        "the absolute refusal names its reason: {absolute:?}"
    );

    // exec: a failing command is honest output with its exit code
    let failing = registry
        .call(
            &spec("exec"),
            &serde_json::json!({"cmd": ["sh", "-c", "echo oops >&2; exit 3"]}),
        )
        .await;
    assert!(
        !failing.is_error,
        "the tool ran; the command failed: {failing:?}"
    );
    assert!(failing.output.contains("exit code: 3"), "{failing:?}");

    // echo: the string contract
    let echo = registry
        .call(
            &spec("echo"),
            &serde_json::json!({"message": "hello tools"}),
        )
        .await;
    assert!(!echo.is_error);
    assert_eq!(echo.output, "hello tools");
    let no_arg = registry.call(&spec("echo"), &serde_json::json!({})).await;
    assert!(no_arg.is_error, "a missing argument refuses");

    // session tools resolve; an unknown name is an error, not a skip
    let resolved = registry.resolve_session_tools(&["echo".to_string(), "exec".to_string()])?;
    assert_eq!(resolved.len(), 2);
    assert!(
        registry
            .resolve_session_tools(&["no_such_tool".to_string()])
            .is_err(),
        "an unknown session tool errors at creation"
    );
    Ok(())
}

/// The MCP host over the real child-process transport: a Python MCP
/// server is spawned, handshakes, and only its declared tool is
/// bridged and callable; an undeclared tool denies even though the
/// server offers it.
#[tokio::test]
async fn the_mcp_host_bridges_a_real_child_process_server() -> TestResult<()> {
    let dir = tempfile_workspace()?;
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
    let registry = ToolRegistry::new(catalog, Arc::new(host), dir, 5);
    let spec = registry
        .catalog()
        .entry("python.echo")
        .expect("the bridged spec")
        .clone();
    let called = registry
        .call(&spec, &serde_json::json!({"message": "over the wire"}))
        .await;
    assert!(!called.is_error, "{called:?}");
    assert_eq!(called.output, "echo: over the wire");

    // An undeclared tool denies even though the server offers it.
    let undeclared = registry
        .mcp()
        .call_tool("python", "undeclared", &serde_json::json!({}))
        .await;
    assert!(undeclared.is_error, "an undeclared tool denies");
    assert!(
        undeclared.output.contains("not in the registry"),
        "{undeclared:?}"
    );

    // An unknown server denies, fail-closed.
    let unknown = registry
        .mcp()
        .call_tool("nowhere", "echo", &serde_json::json!({}))
        .await;
    assert!(unknown.is_error, "an unknown server denies");
    assert!(unknown.output.contains("not connected"), "{unknown:?}");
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
        .call_tool("ghost", "echo", &serde_json::json!({}))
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

/// A fresh temp directory to use as a workspace.
fn tempfile_workspace() -> TestResult<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("harness-tools-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
