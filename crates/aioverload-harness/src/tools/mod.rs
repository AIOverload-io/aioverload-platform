//! The tool registry: tools are MCP — a built-in toolset expressed as the
//! committed `catalogs/tools.json` data file plus any MCP server declared
//! for the session in the configuration, all shown to the model as JSON
//! schemas.
//!
//! A tool is a catalog entry, never code: [`ToolSpec`] carries its name,
//! its description and input schema for the model, its execution backend
//! ([`ToolBackend`] — a local implementation or an MCP server's tool),
//! and above all its **Cedar contract** ([`ToolContract`]): the action and
//! resource every call is decided against, deny by default
//! ([`crate::permissions`]). The same contracts feed iam's policy
//! generator, so the committed Cedar baseline covers routes and tools
//! alike — one generator, one vocabulary.
//!
//! The built-in toolset is deliberately small and honest for round 1:
//! `echo` for the deterministic pipeline, `exec` and the file tools for
//! real work inside the sandbox environment the session is bound to —
//! through the sandbox daemon's HTTP API, with the caller's own bearer
//! token, so every command and file call is decided by the platform
//! guard for the actual caller (FF2; a session an agent holds acts as
//! its delegator there, per ADR-0012). External MCP servers from the
//! configuration are bridged in by the [`mcp`] host; only the tools
//! their entries declare become callable, each through its declared
//! Cedar action — a server that fails to connect contributes no tools,
//! so its calls deny, fail-closed.

use serde::{Deserialize, Serialize};

use aioverload_iam::guard::{Access, ResourceSelector, ResourceSpec, RouteContract, Who};
use aioverload_shared::SharedResult;

pub mod exec;
pub mod files;
pub mod mcp;

/// The directory of the committed tool catalog, relative to the crate
/// root.
pub const TOOL_CATALOG_PATH: &str = "catalogs/tools.json";

/// The Cedar resource kind every tool contract's resource carries.
pub const TOOL_RESOURCE_KIND: &str = "HarnessTool";

/// One tool's Cedar contract: the action its calls are decided against,
/// and the who of its baseline policy. The same shape a route's
/// `x-aioverload-contract` carries, parsed through iam's own types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolContract {
    /// The action id, e.g. `harness.tool.exec`.
    pub action: String,
    /// The access mode; every tool is `signed_in`.
    pub access: Access,
    /// The resource the action targets — the tool itself, as a literal.
    pub resource: ResourceSpec,
    /// Who may call the tool, as the policy generator renders it.
    pub who: Who,
}

/// A tool's execution backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolBackend {
    /// The deterministic echo: returns the message unchanged.
    Echo,
    /// Runs a command in the session's sandbox environment through the
    /// sandbox daemon's collected exec API, with the caller's own
    /// bearer token ([`exec::run_command`]).
    Exec,
    /// Reads a text file from the session's sandbox environment
    /// workspace ([`files::read_file`]).
    ReadFile,
    /// Writes a text file inside the session's sandbox environment
    /// workspace ([`files::write_file`]).
    WriteFile,
    /// Calls one tool of a configured external MCP server
    /// ([`mcp::McpHost`]).
    Mcp {
        /// The configured server's name.
        server: String,
        /// The tool's name at that server.
        tool: String,
    },
}

/// One tool catalog entry: everything the model, the gate and the
/// executor need.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    /// The tool's registry name — what the model calls and what the
    /// Cedar resource id is.
    pub name: String,
    /// The description the model sees.
    pub description: String,
    /// The JSON Schema of the tool's arguments, shown to the model.
    pub input_schema: serde_json::Value,
    /// How the tool executes.
    pub backend: ToolBackend,
    /// The Cedar contract every call is decided against.
    pub contract: ToolContract,
}

impl ToolSpec {
    /// The tool's contract as a route contract for the policy generator:
    /// the same wire a route's `x-aioverload-contract` carries, with the
    /// positional fields filled as a virtual tool route.
    #[must_use]
    pub fn route_contract(&self) -> RouteContract {
        RouteContract {
            method: "POST".to_string(),
            path: format!("/v0/tools/{}", self.name),
            operation_id: format!("tool_{}", self.name),
            action: self.contract.action.clone(),
            resource: self.contract.resource.clone(),
            access: self.contract.access,
            who: self.contract.who.clone(),
        }
    }

    /// Validates one entry: a non-empty unique name, an object input
    /// schema, a complete contract.
    fn validate(&self, seen: &mut std::collections::BTreeSet<String>) -> SharedResult<()> {
        if self.name.trim().is_empty() {
            return Err("a tool entry carries an empty name".into());
        }
        if !seen.insert(self.name.clone()) {
            return Err(format!("the tool `{}` is declared twice", self.name).into());
        }
        if !self.input_schema.is_object() {
            return Err(format!("the tool `{}` input schema is not an object", self.name).into());
        }
        if self.contract.action.trim().is_empty() {
            return Err(format!("the tool `{}` declares no Cedar action", self.name).into());
        }
        if self.contract.resource.kind != TOOL_RESOURCE_KIND {
            return Err(format!(
                "the tool `{}` contracts against resource kind `{}`, not `{TOOL_RESOURCE_KIND}`",
                self.name, self.contract.resource.kind
            )
            .into());
        }
        if !matches!(
            self.contract.resource.selector,
            ResourceSelector::Literal { .. }
        ) {
            return Err(format!(
                "the tool `{}` must contract against a literal resource (the tool itself)",
                self.name
            )
            .into());
        }
        if let ToolBackend::Mcp { server, tool } = &self.backend
            && (server.trim().is_empty() || tool.trim().is_empty())
        {
            return Err(format!(
                "the tool `{}` has an MCP backend without a server or tool name",
                self.name
            )
            .into());
        }
        Ok(())
    }
}

/// The tool catalog: the committed built-ins plus configured extras and
/// the tools of configured MCP servers, merged by name (a configured
/// entry overrides a built-in with the same name — how a deployment
/// tightens a tool's `who` without a code change).
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCatalog {
    entries: Vec<ToolSpec>,
}

impl ToolCatalog {
    /// Loads the committed built-in toolset.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, malformed, or an entry
    /// is incomplete — a build-time mistake caught at daemon start.
    pub fn load_committed() -> SharedResult<Self> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        Self::load_file(&root.join(TOOL_CATALOG_PATH))
    }

    /// Loads a catalog from one JSON file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, malformed, or an entry
    /// is incomplete.
    pub fn load_file(path: &std::path::Path) -> SharedResult<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("the tool catalog `{}` cannot be read: {e}", path.display()))?;
        let parsed: ToolCatalogFile = serde_json::from_str(&raw)
            .map_err(|e| format!("the tool catalog `{}` is malformed: {e}", path.display()))?;
        let mut catalog = ToolCatalog {
            entries: Vec::new(),
        };
        catalog.merge(parsed.tools)?;
        Ok(catalog)
    }

    /// Merges entries by name: a same-name entry replaces the earlier
    /// one (the deployment's tighten-without-code path); every entry
    /// validates first. A name may not appear twice in one batch.
    ///
    /// # Errors
    ///
    /// Returns the first validation error, naming the entry.
    pub fn merge(&mut self, entries: Vec<ToolSpec>) -> SharedResult<()> {
        // Duplicates are checked within the incoming batch only: a
        // same-name entry overriding a catalog entry is the point.
        let mut batch: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for entry in entries {
            entry.validate(&mut batch)?;
            if let Some(existing) = self
                .entries
                .iter_mut()
                .find(|other| other.name == entry.name)
            {
                *existing = entry;
            } else {
                self.entries.push(entry);
            }
        }
        Ok(())
    }

    /// Every entry, in declaration order.
    #[must_use]
    pub fn entries(&self) -> &[ToolSpec] {
        &self.entries
    }

    /// One entry by name.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&ToolSpec> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// The catalog's contracts for the policy generator: one route
    /// contract per tool.
    #[must_use]
    pub fn route_contracts(&self) -> Vec<RouteContract> {
        self.entries.iter().map(ToolSpec::route_contract).collect()
    }
}

/// The committed catalog file's shape.
#[derive(Debug, Deserialize)]
struct ToolCatalogFile {
    tools: Vec<ToolSpec>,
}

/// How the registry reaches the sandbox daemon for the built-in
/// exec/file tools — the NATS command face (primary, ADR-0013) or the
/// HTTP API (the documented alternative).
#[derive(Clone)]
pub enum SandboxBackend {
    /// The sandbox's durable command face over the daemon's own bus; the
    /// caller's bearer mints the per-command proofs through iam.
    Nats {
        /// The daemon's bus.
        bus: aioverload_events::EventBus,
        /// The iam API base URL, for `POST /v0/command-proofs`.
        iam_url: String,
        /// The bounded wait for one command's reply.
        timeout: std::time::Duration,
    },
    /// The sandbox's HTTP API at this base URL.
    Http(String),
}

/// A per-call sandbox connection: built on the fly with the caller's own
/// verified bearer, never persisted, never logged.
pub enum SandboxConn {
    /// The NATS command client (a fresh proof per command).
    Nats(aioverload_sandbox::client::CommandClient),
    /// The HTTP client (the bearer rides every request).
    Http(aioverload_sandbox::SandboxClient),
}

/// The resolved execution side of the registry: the catalog plus the
/// running MCP connections and the sandbox backend, one `call` for every
/// gated tool call.
#[derive(Clone)]
pub struct ToolRegistry {
    catalog: ToolCatalog,
    mcp: std::sync::Arc<mcp::McpHost>,
    sandbox: Option<SandboxBackend>,
    mcp_timeout_secs: u64,
}

impl ToolRegistry {
    /// Assembles the registry from the catalog, the connected MCP host
    /// and the backends' knobs. `sandbox` unset makes the built-in
    /// `exec`/`read_file`/`write_file` tools answer an honest error — a
    /// catalog without them needs no sandbox at all.
    #[must_use]
    pub fn new(
        catalog: ToolCatalog,
        mcp: std::sync::Arc<mcp::McpHost>,
        sandbox: Option<SandboxBackend>,
        mcp_timeout_secs: u64,
    ) -> Self {
        ToolRegistry {
            catalog,
            mcp,
            sandbox,
            mcp_timeout_secs,
        }
    }

    /// The catalog this registry resolves against.
    #[must_use]
    pub fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    /// The MCP host this registry calls through.
    #[must_use]
    pub fn mcp(&self) -> &std::sync::Arc<mcp::McpHost> {
        &self.mcp
    }

    /// Assembles the per-call sandbox connection, or the honest error:
    /// the sandbox must be configured, the session must be bound to one
    /// of its environments (`env_id`), and the turn must carry the
    /// caller's verified bearer — the sandbox decides with that
    /// credential (a delegated agent's token mints proofs that verify
    /// against the delegator's ownership there, ADR-0012), and nothing
    /// here widens it. The bearer lives only in this call: never
    /// persisted, never logged.
    fn sandbox_conn(
        &self,
        env_id: Option<uuid::Uuid>,
        bearer: Option<&crate::guard::VerifiedBearer>,
    ) -> Result<(SandboxConn, uuid::Uuid), ToolOutput> {
        let Some(backend) = self.sandbox.as_ref() else {
            return Err(ToolOutput::error(
                "the sandbox is not configured (tools.sandbox_transport = \"none\"); the sandbox tools are not usable in this deployment",
            ));
        };
        let Some(env_id) = env_id else {
            return Err(ToolOutput::error(
                "the session is not bound to a sandbox environment (env_id); create it with an env to use the sandbox tools",
            ));
        };
        let Some(bearer) = bearer else {
            return Err(ToolOutput::error(
                "the turn carries no verified caller token; the sandbox tools cannot act without the caller's credential",
            ));
        };
        match backend {
            SandboxBackend::Nats {
                bus,
                iam_url,
                timeout,
            } => {
                let minter = match aioverload_sandbox::client::IamProofMinter::new(
                    iam_url,
                    bearer.token(),
                ) {
                    Ok(minter) => minter,
                    Err(error) => {
                        return Err(ToolOutput::error(format!(
                            "the sandbox proof minter could not be built: {error}"
                        )));
                    }
                };
                let client = aioverload_sandbox::client::CommandClient::new(
                    bus.clone(),
                    std::sync::Arc::new(minter),
                )
                .with_source(crate::session::SOURCE)
                .with_timeout(*timeout);
                Ok((SandboxConn::Nats(client), env_id))
            }
            SandboxBackend::Http(base) => {
                match aioverload_sandbox::SandboxClient::with_bearer_token(base, bearer.token()) {
                    Ok(client) => Ok((SandboxConn::Http(client), env_id)),
                    Err(error) => Err(ToolOutput::error(format!(
                        "the sandbox client could not be built: {error}"
                    ))),
                }
            }
        }
    }

    /// Resolves a session's declared tools against the catalog; an
    /// unknown name is an error at session creation, not a silent skip.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first unknown tool.
    pub fn resolve_session_tools(&self, names: &[String]) -> SharedResult<Vec<ToolSpec>> {
        let mut resolved = Vec::with_capacity(names.len());
        for name in names {
            let entry = self.catalog.entry(name).ok_or_else(|| {
                format!(
                    "no tool `{name}` in the registry: {} known",
                    self.catalog
                        .entries()
                        .iter()
                        .map(|entry| entry.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?;
            resolved.push(entry.clone());
        }
        Ok(resolved)
    }

    /// Executes one tool call — the step after the gate allowed it. A
    /// failed execution is an error result, not a panic: the loop feeds
    /// it back to the model honestly. The cancellation token bounds the
    /// MCP backends: a stop request abandons a call that waits on its
    /// server (the sandbox backends are bounded by the daemon).
    /// `env_id` and `bearer` serve the built-in sandbox tools: the
    /// environment the session is bound to and the caller's verified
    /// credential, presented to the sandbox daemon.
    ///
    /// # Errors
    ///
    /// Returns an error when the backend fails; the message becomes the
    /// tool result's output with `is_error` set.
    pub async fn call(
        &self,
        spec: &ToolSpec,
        arguments: &serde_json::Value,
        cancel: &tokio_util::sync::CancellationToken,
        env_id: Option<uuid::Uuid>,
        bearer: Option<&crate::guard::VerifiedBearer>,
    ) -> ToolOutput {
        match &spec.backend {
            ToolBackend::Echo => match arguments.get("message").and_then(|m| m.as_str()) {
                Some(message) => ToolOutput::ok(message.to_string()),
                None => ToolOutput::error("the echo tool needs a string `message` argument"),
            },
            ToolBackend::Exec => match self.sandbox_conn(env_id, bearer) {
                Ok((conn, env_id)) => exec::run_command(&conn, env_id, arguments).await,
                Err(output) => output,
            },
            ToolBackend::ReadFile => match self.sandbox_conn(env_id, bearer) {
                Ok((conn, env_id)) => files::read_file(&conn, env_id, arguments).await,
                Err(output) => output,
            },
            ToolBackend::WriteFile => match self.sandbox_conn(env_id, bearer) {
                Ok((conn, env_id)) => files::write_file(&conn, env_id, arguments).await,
                Err(output) => output,
            },
            ToolBackend::Mcp { server, tool } => {
                self.mcp
                    .call_tool(
                        server,
                        tool,
                        arguments,
                        cancel,
                        std::time::Duration::from_secs(self.mcp_timeout_secs.max(1)),
                    )
                    .await
            }
        }
    }
}

/// One tool call's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    /// The output text.
    pub output: String,
    /// Whether the output is an error.
    pub is_error: bool,
}

impl ToolOutput {
    /// A successful output.
    #[must_use]
    pub fn ok(output: impl Into<String>) -> Self {
        ToolOutput {
            output: output.into(),
            is_error: false,
        }
    }

    /// A failed output.
    #[must_use]
    pub fn error(output: impl Into<String>) -> Self {
        ToolOutput {
            output: output.into(),
            is_error: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid spec, for the matrix tests.
    #[must_use]
    pub fn test_spec(name: &str, action: &str) -> ToolSpec {
        ToolSpec {
            name: name.to_string(),
            description: format!("the {name} tool"),
            input_schema: serde_json::json!({"type": "object"}),
            backend: ToolBackend::Echo,
            contract: ToolContract {
                action: action.to_string(),
                access: Access::SignedIn,
                resource: ResourceSpec {
                    kind: TOOL_RESOURCE_KIND.to_string(),
                    selector: ResourceSelector::Literal {
                        id: name.to_string(),
                    },
                },
                who: Who::default(),
            },
        }
    }

    /// The committed built-in toolset loads, validates, and carries the
    /// four planned tools with complete Cedar contracts.
    #[test]
    fn the_committed_toolset_loads() -> SharedResult<()> {
        let catalog = ToolCatalog::load_committed()?;
        let names: Vec<&str> = catalog
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["echo", "exec", "read_file", "write_file"]);
        for entry in catalog.entries() {
            assert_eq!(entry.contract.resource.kind, "HarnessTool");
            assert!(entry.contract.action.starts_with("harness.tool."));
            assert!(matches!(
                entry.contract.resource.selector,
                ResourceSelector::Literal { ref id } if id == &entry.name
            ));
        }
        assert!(catalog.entry("echo").is_some());
        assert!(catalog.entry("no-such-tool").is_none());
        Ok(())
    }

    /// The route-contract mapping: every tool becomes a signed-in route
    /// contract over its own action — the exact wire the policy
    /// generator consumes.
    #[test]
    fn tools_map_to_route_contracts() {
        let catalog = ToolCatalog::load_committed().unwrap();
        let contracts = catalog.route_contracts();
        assert_eq!(contracts.len(), 4);
        let exec = contracts
            .iter()
            .find(|contract| contract.action == "harness.tool.exec")
            .expect("the exec contract");
        assert_eq!(exec.method, "POST");
        assert_eq!(exec.path, "/v0/tools/exec");
        assert_eq!(exec.operation_id, "tool_exec");
        assert_eq!(exec.resource.kind, "HarnessTool");
        assert_eq!(exec.access, Access::SignedIn);
    }

    /// Malformed entries refuse to load: empty names, duplicate names,
    /// non-object schemas, missing actions, wrong resource kinds, and
    /// non-literal selectors.
    #[test]
    fn malformed_entries_refuse_to_load() -> SharedResult<()> {
        let mut bad = test_spec("good", "harness.tool.good");
        bad.name = "  ".into();
        let mut catalog = ToolCatalog {
            entries: Vec::new(),
        };
        assert!(catalog.merge(vec![bad]).is_err());

        let mut wrong_kind = test_spec("wrong-kind", "harness.tool.wrong");
        wrong_kind.contract.resource.kind = "Widget".into();
        assert!(catalog.merge(vec![wrong_kind]).is_err());

        let mut non_literal = test_spec("non-literal", "harness.tool.nonl");
        non_literal.contract.resource.selector = ResourceSelector::Caller;
        assert!(catalog.merge(vec![non_literal]).is_err());

        let mut bad_schema = test_spec("bad-schema", "harness.tool.bads");
        bad_schema.input_schema = serde_json::json!("not an object");
        assert!(catalog.merge(vec![bad_schema]).is_err());

        let mut no_action = test_spec("no-action", "  ");
        no_action.contract.action = String::new();
        assert!(catalog.merge(vec![no_action]).is_err());

        let mut incomplete_mcp = test_spec("incomplete-mcp", "harness.tool.mcp");
        incomplete_mcp.backend = ToolBackend::Mcp {
            server: "  ".into(),
            tool: "whatever".into(),
        };
        assert!(catalog.merge(vec![incomplete_mcp]).is_err());
        Ok(())
    }

    /// Extras merge by name — the deployment's tighten-without-code
    /// path — and duplicates refuse.
    #[test]
    fn extras_merge_by_name() -> SharedResult<()> {
        let mut catalog = ToolCatalog::load_committed()?;
        let mut tightened = test_spec("exec", "harness.tool.exec");
        tightened.contract.who = Who {
            roles: vec!["org-admin".to_string()],
            ..Who::default()
        };
        catalog.merge(vec![tightened])?;
        assert_eq!(
            catalog.entry("exec").unwrap().contract.who.roles,
            vec!["org-admin".to_string()]
        );

        let duplicate = test_spec("exec", "harness.tool.exec.duplicate");
        let repeated = test_spec("exec", "harness.tool.exec.repeated");
        assert!(
            catalog.merge(vec![duplicate, repeated]).is_err(),
            "a name may not appear twice in one batch"
        );
        Ok(())
    }

    /// The session resolution names the unknown tool and the known ones.
    #[test]
    fn session_tool_resolution_names_unknowns() -> SharedResult<()> {
        let registry = ToolRegistry::new(
            ToolCatalog::load_committed()?,
            std::sync::Arc::new(mcp::McpHost::empty()),
            None,
            60,
        );
        let resolved = registry.resolve_session_tools(&["echo".to_string()])?;
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "echo");

        let err = registry
            .resolve_session_tools(&["no-such".to_string()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("no tool `no-such`"), "{err}");
        assert!(err.contains("echo"), "the error names the registry: {err}");
        Ok(())
    }
}
