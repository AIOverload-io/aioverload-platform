//! The MCP client host: connects the MCP servers declared in the
//! configuration (over stdio, via rmcp) and bridges their tools into the
//! registry under the session scopes.
//!
//! A configured server is data: its command, arguments, environment, and
//! the **declared tool contracts** — only the tools an entry names become
//! callable, each through its own Cedar action. Anything else the server
//! offers stays outside the registry, so a call to it denies, fail
//! closed. A server that fails to connect is skipped with a warning and
//! contributes no tools — its calls deny the same way. The schema the
//! model sees for a bridged tool is the server's own `input_schema`,
//! read at connect time.

use std::collections::BTreeMap;

use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, Tool};
use rmcp::transport::child_process::TokioChildProcess;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use aioverload_iam::guard::{Access, ResourceSelector, ResourceSpec, Who};
use aioverload_shared::SharedResult;

use super::ToolBackend;
use crate::tools::{TOOL_RESOURCE_KIND, ToolContract, ToolSpec};

/// One configured external MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// The server's name — the bridge prefix of its tools.
    pub name: String,
    /// The command to spawn (stdio transport). It may be bare (`npx`):
    /// it resolves through the child's `PATH` — the inherited daemon
    /// one or the configured override (see [`Self::env`]).
    pub command: String,
    /// The command's arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// The child's environment variables. The spawned server is a child
    /// of the daemon, but not an heir: the child's environment is
    /// cleared at spawn and rebuilt from exactly two sources, so no
    /// daemon credential — a bearer token, a database URL, a provider
    /// key — can reach the child by construction. The two sources:
    /// these configured entries (applied last, so a configured `PATH`
    /// overrides the inherited one), and the daemon's `PATH` — the one
    /// inherited survivor, because a bare command like `npx` resolves
    /// through it at spawn, the server's own subprocesses resolve
    /// through it after, and a directory search path is a list of
    /// directories, not a credential. The surviving name is hardcoded,
    /// never a pattern, so a configured server cannot smuggle another
    /// inheritance. A server that needs anything else (a `HOME`, a
    /// `SystemRoot`, a token of its own) names it here explicitly —
    /// the configuration is trusted, and everything it does not name
    /// is scrubbed. Malformed entries (an empty or `=`-bearing key, a
    /// NUL) refuse at assembly through [`Self::validate`], before any
    /// child is spawned.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The tools this server contributes: only a declared entry becomes
    /// callable, through its declared Cedar action.
    #[serde(default)]
    pub tools: Vec<McpToolContract>,
}

impl McpServerConfig {
    /// Validates one server's entry at assembly — the loud boot-time
    /// check, before any child is spawned: since the child's
    /// environment is total (cleared and rebuilt, see [`Self::env`]),
    /// a mistake in the entries is refused here rather than discovered
    /// as a spawn failure or, worse, a silently broken child. A name
    /// the registry could not address, an `env` key that cannot exist
    /// in an environment block (empty, `=`, NUL), or a NUL-bearing
    /// value, is a configuration mistake.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the server and the malformed
    /// piece.
    pub fn validate(&self) -> SharedResult<()> {
        if self.name.trim().is_empty() {
            return Err("a configured MCP server carries an empty name".into());
        }
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(format!(
                    "the MCP server `{}` configures an env key that cannot exist in an environment block: {key:?}",
                    self.name
                )
                .into());
            }
            if value.contains('\0') {
                return Err(format!(
                    "the MCP server `{}` configures a NUL-bearing value for the env key {key:?}",
                    self.name
                )
                .into());
            }
        }
        Ok(())
    }
}

/// One declared tool of a configured MCP server: its name at the server,
/// and the Cedar contract its calls are decided against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolContract {
    /// The tool's name at the server.
    pub tool: String,
    /// The Cedar action the calls are decided against, e.g.
    /// `harness.tool.mcp.git.status`.
    pub action: String,
    /// The roles that grant the call; empty means any authenticated
    /// principal.
    #[serde(default)]
    pub roles: Vec<String>,
}

impl McpToolContract {
    /// The registry name of this bridged tool: `<server>.<tool>`.
    #[must_use]
    pub fn registry_name(&self, server: &str) -> String {
        format!("{server}.{}", self.tool)
    }
}

/// The running MCP connections: one connected peer per configured server
/// that came up, and the tool specs it contributed. The running client
/// service is held — dropping it would tear down the child process.
#[derive(Debug, Default)]
pub struct McpHost {
    servers: Vec<ConnectedServer>,
}

/// One connected MCP server: its peer (the client half of the stdio
/// session) and its bridged tools.
struct ConnectedServer {
    name: String,
    peer: rmcp::service::Peer<RoleClient>,
    /// Held for lifetime, never read: dropping it would tear down the
    /// child process. The leading underscore documents the intent.
    _service: RunningClient,
    tools: Vec<ToolSpec>,
}

/// The running client half of one stdio session.
type RunningClient = rmcp::service::RunningService<RoleClient, ()>;

impl std::fmt::Debug for ConnectedServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectedServer")
            .field("name", &self.name)
            .field("tools", &self.tools.len())
            .finish()
    }
}

impl McpHost {
    /// An empty host: no servers, no tools — every MCP call denies.
    #[must_use]
    pub fn empty() -> Self {
        McpHost::default()
    }

    /// Connects every configured server over stdio, lists its tools, and
    /// bridges the declared ones. The entries validate first — every
    /// server, before any child is spawned — so a configuration
    /// mistake is a boot-time refusal, never a spawn-time surprise. A
    /// server that fails to spawn or handshake is skipped with a
    /// warning; its calls deny — fail closed, never fatal to the
    /// daemon.
    ///
    /// # Errors
    ///
    /// Returns an error when a configured server's entry is malformed
    /// (an empty name, an unrepresentable `env` entry) — a
    /// configuration mistake caught at assembly, before any session
    /// can lean on it and before any child exists.
    pub async fn connect(configs: &[McpServerConfig]) -> SharedResult<Self> {
        for config in configs {
            config.validate()?;
        }
        let mut servers = Vec::new();
        for config in configs {
            match Self::connect_one(config).await {
                Ok((peer, service, listed)) => {
                    let specs = bridge_specs(config, &listed);
                    aioverload_shared::tracing::info!(
                        server = %config.name,
                        listed = listed.len(),
                        bridged = specs.len(),
                        "the MCP server is connected"
                    );
                    servers.push(ConnectedServer {
                        name: config.name.clone(),
                        peer,
                        _service: service,
                        tools: specs,
                    });
                }
                Err(error) => {
                    aioverload_shared::tracing::warn!(
                        error = %error,
                        server = %config.name,
                        "the MCP server could not be connected; its tools are not callable (deny by default)"
                    );
                }
            }
        }
        Ok(McpHost { servers })
    }

    /// Connects one server: spawn, handshake, list tools. The child's
    /// environment is scrubbed — cleared, then rebuilt from the
    /// daemon's `PATH` plus the configured entries (see
    /// [`McpServerConfig::env`]) — so nothing the daemon holds
    /// reaches the child beyond the two documented sources.
    async fn connect_one(
        config: &McpServerConfig,
    ) -> SharedResult<(rmcp::service::Peer<RoleClient>, RunningClient, Vec<Tool>)> {
        let mut command = Command::new(&config.command);
        command.args(&config.args);
        // F4: the child inherits nothing by default. The environment is
        // cleared, then rebuilt from exactly the manifest's `env` plus
        // the daemon's PATH — the one survivor, applied first so a
        // configured PATH overrides it. PATH survives because a bare
        // command and the server's own subprocesses resolve through it,
        // and a directory search path is not a credential; every other
        // daemon variable — every credential it holds — is gone by
        // construction.
        command.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        for (key, value) in &config.env {
            command.env(key, value);
        }
        let transport =
            TokioChildProcess::new(command).map_err(|e| format!("failed to spawn: {e}"))?;
        use rmcp::ServiceExt;
        let client =
            ().serve(transport)
                .await
                .map_err(|e| format!("the MCP handshake failed: {e}"))?;
        let peer = client.peer().clone();
        let listed = peer
            .list_tools(None)
            .await
            .map_err(|e| format!("listing the server's tools failed: {e}"))?
            .tools;
        Ok((peer, client, listed))
    }

    /// Every tool the connected servers contributed.
    #[must_use]
    pub fn tool_specs(&self) -> Vec<ToolSpec> {
        self.servers
            .iter()
            .flat_map(|server| server.tools.iter().cloned())
            .collect()
    }

    /// The connected server names, for logs and tests.
    #[must_use]
    pub fn server_names(&self) -> Vec<&str> {
        self.servers.iter().map(|s| s.name.as_str()).collect()
    }

    /// Calls one tool of one connected server, bounded two ways: a stop
    /// request cancels the wait, and the configured timeout abandons a
    /// mute server. Either way only the in-flight *request* is dropped
    /// client-side — the external server is not killed and may still be
    /// processing the call. An unknown server or tool is an error result,
    /// not a panic — the gate has already decided the call; this is the
    /// honest execution half.
    ///
    /// # Errors
    ///
    /// Never returns `Err`: a missing server or tool, a cancelled call,
    /// a timeout or a refused call is an error [`super::ToolOutput`], fed
    /// back to the model.
    pub async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        arguments: &serde_json::Value,
        cancel: &tokio_util::sync::CancellationToken,
        timeout: std::time::Duration,
    ) -> super::ToolOutput {
        let Some(connected) = self.servers.iter().find(|s| s.name == server) else {
            return super::ToolOutput::error(format!(
                "the MCP server `{server}` is not connected; its tools are not callable"
            ));
        };
        if !connected.tools.iter().any(|spec| {
            matches!(&spec.backend, ToolBackend::Mcp { server: s, tool: t } if s == server && t == tool)
        }) {
            return super::ToolOutput::error(format!(
                "the tool `{tool}` of the MCP server `{server}` is not in the registry; undeclared tools deny"
            ));
        }
        let object = match arguments.as_object() {
            Some(object) => object.clone(),
            None => {
                return super::ToolOutput::error("the MCP tool arguments must be a JSON object");
            }
        };
        let mut params = CallToolRequestParams::default();
        params.name = tool.to_string().into();
        params.arguments = Some(object);
        let invoked = connected.peer.call_tool(params);
        let result = tokio::select! {
            _ = cancel.cancelled() => {
                return super::ToolOutput::error(format!(
                    "the call to `{server}.{tool}` was cancelled by a stop request; it was abandoned in flight and the server may still be processing it"
                ));
            }
            result = tokio::time::timeout(timeout, invoked) => match result {
                Ok(result) => result,
                Err(_) => {
                    return super::ToolOutput::error(format!(
                        "the call to `{server}.{tool}` did not answer within {timeout:?} and was abandoned; the server may still be processing it"
                    ));
                }
            },
        };
        match result {
            Ok(result) => {
                let text = result
                    .content
                    .iter()
                    .map(|block| match block {
                        rmcp::model::ContentBlock::Text(text) => text.text.clone(),
                        _ => "(non-text content)".to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if result.is_error.unwrap_or(false) {
                    super::ToolOutput::error(text)
                } else {
                    super::ToolOutput::ok(text)
                }
            }
            Err(error) => super::ToolOutput::error(format!(
                "the MCP call to `{server}.{tool}` failed: {error}"
            )),
        }
    }
}

/// Bridges a server's declared contracts with what it actually lists:
/// only a declared tool the server offers becomes a registry entry, with
/// the server's schema and the declared Cedar contract.
fn bridge_specs(config: &McpServerConfig, listed: &[Tool]) -> Vec<ToolSpec> {
    let mut specs = Vec::new();
    for contract in &config.tools {
        let Some(listed_tool) = listed.iter().find(|tool| tool.name == contract.tool) else {
            aioverload_shared::tracing::warn!(
                server = %config.name,
                tool = %contract.tool,
                "the declared MCP tool is not offered by its server; it stays uncallable"
            );
            continue;
        };
        let registry_name = contract.registry_name(&config.name);
        specs.push(ToolSpec {
            name: registry_name.clone(),
            description: listed_tool
                .description
                .as_deref()
                .unwrap_or("an external MCP tool")
                .to_string(),
            input_schema: serde_json::to_value(&*listed_tool.input_schema)
                .unwrap_or(serde_json::json!({"type": "object"})),
            backend: ToolBackend::Mcp {
                server: config.name.clone(),
                tool: contract.tool.clone(),
            },
            contract: ToolContract {
                action: contract.action.clone(),
                access: Access::SignedIn,
                resource: ResourceSpec {
                    kind: TOOL_RESOURCE_KIND.to_string(),
                    selector: ResourceSelector::Literal { id: registry_name },
                },
                who: Who {
                    roles: contract.roles.clone(),
                    self_resource: false,
                    owner: false,
                    // An MCP tool contract gates on roles only — no owner or
                    // member arm exists for a tool route.
                    members: false,
                },
            },
        });
    }
    specs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use rmcp::RoleServer;
    use rmcp::model::{
        CallToolResult, ContentBlock, ListToolsResult, PaginatedRequestParams, ServerConfig,
    };
    use rmcp::service::{RequestContext, RunningService};
    use rmcp::{ServerHandler, ServiceExt};

    /// An in-process MCP server offering one tool: `echo`, answering
    /// with the message it was given. The client and the server halves
    /// run over a tokio duplex — no network, no child process, the real
    /// rmcp wire both ways.
    #[derive(Debug, Clone, Default)]
    struct EchoServer;

    /// A mute MCP server: it handshakes, lists its `echo` tool, then
    /// never answers a call — the silent peer of the timeout and
    /// cancellation proofs.
    #[derive(Debug, Clone, Default)]
    struct SilentServer;

    /// The `echo` tool both test servers list.
    fn echo_tool() -> Tool {
        // rmcp's `Tool` is `#[non_exhaustive]`: no struct literal, no
        // functional update from outside the crate — Default plus field
        // assignment is the only construction, so the lint is allowed.
        #[allow(clippy::field_reassign_with_default)]
        let mut echo = Tool::default();
        echo.name = "echo".into();
        echo.title = Some("Echo".into());
        echo.description = Some("Echo the message back.".into());
        echo.input_schema = Arc::new(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "properties": {"message": {"type": "string"}},
                "required": ["message"]
            }))
            .expect("the schema parses"),
        );
        echo
    }

    impl ServerHandler for EchoServer {
        fn get_info(&self) -> ServerConfig {
            let mut info = ServerConfig::default();
            info.capabilities.tools = Some(rmcp::model::ToolsCapability::default());
            info
        }

        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, rmcp::ErrorData> {
            Ok(ListToolsResult {
                tools: vec![echo_tool()],
                ..ListToolsResult::default()
            })
        }

        async fn call_tool(
            &self,
            request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            let message = request
                .arguments
                .as_ref()
                .and_then(|args| args.get("message"))
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            let mut result = CallToolResult::default();
            result.content = vec![ContentBlock::text(message.to_string())];
            Ok(rmcp::model::CallToolResponse::Complete(result))
        }
    }

    impl ServerHandler for SilentServer {
        fn get_info(&self) -> ServerConfig {
            let mut info = ServerConfig::default();
            info.capabilities.tools = Some(rmcp::model::ToolsCapability::default());
            info
        }

        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, rmcp::ErrorData> {
            Ok(ListToolsResult {
                tools: vec![echo_tool()],
                ..ListToolsResult::default()
            })
        }

        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            let () = std::future::pending().await;
            unreachable!("the mute server never answers a call");
        }
    }

    /// Assembles a one-server host whose halves run over a duplex: the
    /// same handshake, list and call path as the child-process
    /// production transport, without a child. The two halves must come
    /// up concurrently — the client's `serve` returns only after the
    /// handshake completes, which needs the server half already
    /// running — so the server is spawned first. The host owns the
    /// client half; the caller holds the server half for the test's
    /// lifetime.
    async fn in_process_host(
        config: McpServerConfig,
    ) -> SharedResult<(McpHost, RunningService<RoleServer, EchoServer>)> {
        in_process_host_with(config, EchoServer).await
    }

    /// The same host assembly over any server handler — the mute
    /// server's setup path, identical to the echo one's.
    async fn in_process_host_with<S: ServerHandler>(
        config: McpServerConfig,
        handler: S,
    ) -> SharedResult<(McpHost, RunningService<RoleServer, S>)> {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (server_ready, server_result) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            match handler.serve(server_side).await {
                Ok(server) => {
                    let _ = server_ready.send(Ok(server));
                }
                Err(error) => {
                    let _ = server_ready.send(Err(format!("the server half failed: {error}")));
                }
            }
        });
        let client = ()
            .serve(client_side)
            .await
            .map_err(|e| format!("the client handshake failed: {e}"))?;
        let server = server_result
            .await
            .map_err(|_| "the server half was dropped".to_string())?
            .map_err(|e| e.to_string())?;
        let peer = client.peer().clone();
        let listed = peer
            .list_tools(None)
            .await
            .map_err(|e| format!("listing failed: {e}"))?
            .tools;
        let specs = bridge_specs(&config, &listed);
        let host = McpHost {
            servers: vec![ConnectedServer {
                name: config.name.clone(),
                peer,
                _service: client,
                tools: specs,
            }],
        };
        Ok((host, server))
    }

    /// A declared tool the server offers becomes a registry entry with
    /// the server's schema and the declared Cedar contract.
    #[test]
    fn declared_tools_bridge_with_their_contracts() {
        let config = McpServerConfig {
            name: "echo-server".into(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: vec![McpToolContract {
                tool: "echo".into(),
                action: "harness.tool.mcp.echo_server.echo".into(),
                roles: vec![],
            }],
        };
        let mut listed_tool = Tool::default();
        listed_tool.name = "echo".into();
        listed_tool.description = Some("Echo the message back.".into());
        listed_tool.input_schema =
            Arc::new(serde_json::from_value(serde_json::json!({"type": "object"})).unwrap());
        let listed = vec![listed_tool];
        let specs = bridge_specs(&config, &listed);
        assert_eq!(specs.len(), 1);
        let spec = &specs[0];
        assert_eq!(spec.name, "echo-server.echo");
        assert_eq!(spec.contract.action, "harness.tool.mcp.echo_server.echo");
        assert_eq!(spec.contract.resource.kind, "HarnessTool");
        assert!(matches!(
            &spec.backend,
            ToolBackend::Mcp { server, tool } if server == "echo-server" && tool == "echo"
        ));
        assert!(
            spec.input_schema.is_object(),
            "the server's schema is bridged"
        );
        // the contract's literal resource id is the registry name
        assert_eq!(
            spec.contract.resource.selector,
            ResourceSelector::Literal {
                id: "echo-server.echo".into()
            }
        );
    }

    /// A declared tool the server does not offer stays uncallable.
    #[test]
    fn unoffered_tools_stay_uncallable() {
        let config = McpServerConfig {
            name: "s".into(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: vec![McpToolContract {
                tool: "not-offered".into(),
                action: "harness.tool.mcp.s.not_offered".into(),
                roles: vec![],
            }],
        };
        let specs = bridge_specs(&config, &[]);
        assert!(specs.is_empty(), "nothing was offered, nothing bridges");
    }

    /// The full client-server path over a duplex: list, call, honest
    /// errors — the rmcp integration proof without network or child
    /// process.
    #[tokio::test]
    async fn the_full_mcp_path_runs_in_process() -> SharedResult<()> {
        let (host, _server_half) = in_process_host(McpServerConfig {
            name: "echo-server".into(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: vec![McpToolContract {
                tool: "echo".into(),
                action: "harness.tool.mcp.echo_server.echo".into(),
                roles: vec![],
            }],
        })
        .await?;
        assert_eq!(host.server_names(), vec!["echo-server"]);
        assert_eq!(host.tool_specs().len(), 1);

        let output = host
            .call_tool(
                "echo-server",
                "echo",
                &serde_json::json!({"message": "through the wire"}),
                &tokio_util::sync::CancellationToken::new(),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(!output.is_error, "{output:?}");
        assert_eq!(output.output, "through the wire");

        // unknown server and unknown tool deny honestly
        let unknown_server = host
            .call_tool(
                "no-such",
                "echo",
                &serde_json::json!({}),
                &tokio_util::sync::CancellationToken::new(),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(unknown_server.is_error);
        assert!(unknown_server.output.contains("not connected"));
        let unknown_tool = host
            .call_tool(
                "echo-server",
                "undeclared",
                &serde_json::json!({}),
                &tokio_util::sync::CancellationToken::new(),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(unknown_tool.is_error);
        assert!(unknown_tool.output.contains("undeclared tools deny"));
        Ok(())
    }

    /// A configuration with an empty name refuses to connect at all.
    #[tokio::test]
    async fn empty_server_names_refuse() {
        let bad = McpServerConfig {
            name: "  ".into(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: Vec::new(),
        };
        assert!(McpHost::connect(&[bad]).await.is_err());
    }

    /// A well-formed entry validates; an `env` entry that cannot exist
    /// in an environment block — an empty or `=`-bearing key, a NUL in
    /// the key or the value — refuses at assembly, before any child is
    /// spawned: the loud boot-time check for the total environment
    /// semantics, not a spawn-time surprise.
    #[test]
    fn malformed_env_entries_refuse_at_assembly() {
        let mut config = McpServerConfig {
            name: "well-formed".into(),
            command: "npx".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: Vec::new(),
        };
        assert!(config.validate().is_ok(), "the well-formed entry passes");
        config
            .env
            .insert("A_TOKEN_OF_ITS_OWN".into(), "value".into());
        assert!(
            config.validate().is_ok(),
            "a configured entry the server needs is legitimate"
        );

        config.env.insert(String::new(), "orphan-value".into());
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("cannot exist in an environment block"),
            "{err}"
        );
        assert!(
            err.contains("well-formed"),
            "the error names the server: {err}"
        );
        config.env.remove("");

        config.env.insert("HAS=EQUALS".into(), "value".into());
        assert!(config.validate().is_err(), "a key with `=` refuses");
        config.env.remove("HAS=EQUALS");

        config.env.insert("NUL\0KEY".into(), "value".into());
        assert!(config.validate().is_err(), "a NUL-bearing key refuses");
        config.env.remove("NUL\0KEY");

        config.env.insert("GOOD_KEY".into(), "NUL\0VALUE".into());
        assert!(config.validate().is_err(), "a NUL-bearing value refuses");
        config.env.remove("GOOD_KEY");

        assert!(
            config.validate().is_ok(),
            "the entry is clean again after the mistakes are removed"
        );
    }

    /// The empty host denies everything: no servers means no tools.
    #[tokio::test]
    async fn the_empty_host_denies_everything() {
        let host = McpHost::empty();
        assert!(host.server_names().is_empty());
        assert!(host.tool_specs().is_empty());
        let output = host
            .call_tool(
                "any",
                "any",
                &serde_json::json!({}),
                &tokio_util::sync::CancellationToken::new(),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert!(output.is_error);
    }

    /// The mute server's configuration: one declared `echo` tool.
    fn silent_config() -> McpServerConfig {
        McpServerConfig {
            name: "mute".into(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            tools: vec![McpToolContract {
                tool: "echo".into(),
                action: "harness.tool.mcp.mute.echo".into(),
                roles: vec![],
            }],
        }
    }

    /// A call against a mute MCP server is abandoned at the configured
    /// bound: the caller stops waiting with an honest error — and the
    /// error does not pretend the server was killed.
    #[tokio::test]
    async fn a_mute_server_is_abandoned_at_the_bound() -> SharedResult<()> {
        let (host, _server_half) = in_process_host_with(silent_config(), SilentServer).await?;
        assert_eq!(host.tool_specs().len(), 1, "the mute tool bridges");

        let started = std::time::Instant::now();
        let output = host
            .call_tool(
                "mute",
                "echo",
                &serde_json::json!({"message": "anyone there?"}),
                &tokio_util::sync::CancellationToken::new(),
                std::time::Duration::from_millis(200),
            )
            .await;
        assert!(output.is_error, "{output:?}");
        assert!(
            output.output.contains("did not answer within"),
            "the bound names itself: {output:?}"
        );
        assert!(
            output.output.contains("may still be processing"),
            "the abandonment is honest — no claim the server died: {output:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the bound is enforced promptly"
        );
        Ok(())
    }

    /// A stop request lands while a call waits on a mute MCP server:
    /// the call yields at once, naming the cancellation — a stopped
    /// turn is no longer held hostage by a silent tool.
    #[tokio::test]
    async fn a_stop_request_cancels_a_mute_call() -> SharedResult<()> {
        let (host, _server_half) = in_process_host_with(silent_config(), SilentServer).await?;
        let host = std::sync::Arc::new(host);
        let cancel = tokio_util::sync::CancellationToken::new();

        let pending_host = host.clone();
        let pending_cancel = cancel.clone();
        let pending = tokio::spawn(async move {
            pending_host
                .call_tool(
                    "mute",
                    "echo",
                    &serde_json::json!({"message": "wait for it"}),
                    &pending_cancel,
                    std::time::Duration::from_secs(60),
                )
                .await
        });
        // let the call get in flight, then stop the turn
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let stopped = std::time::Instant::now();
        cancel.cancel();
        let output = pending.await.expect("the cancelled call settles");
        assert!(output.is_error, "{output:?}");
        assert!(
            output.output.contains("cancelled by a stop request"),
            "the cancellation is named: {output:?}"
        );
        assert!(
            stopped.elapsed() < std::time::Duration::from_secs(5),
            "the stop is prompt — the 60s bound never bound it"
        );
        Ok(())
    }
}
