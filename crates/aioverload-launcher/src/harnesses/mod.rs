//! The harness adapter registry and the shared launch engine.
//!
//! Harnesses are **data** (ADR-0005): the committed catalog
//! (`catalog/harnesses.toml`, see [`crate::config::HarnessRegistry`) names
//! each harness with its `kind`, and the kind selects the adapter here —
//! adding an ACP-speaking harness is a catalog entry that reuses
//! [`acp::AcpAdapter`] with zero custom code; a curated adapter exists only
//! where a CLI's output needs parsing ([`claude`], [`codex`], [`pi`]).
//!
//! # The launch model (round 1)
//!
//! A launch is one prompt driven to completion inside a sandbox environment:
//!
//! 1. the adapter builds a [`SpawnPlan`] from the catalog entry and the
//!    profile — the argv (prompt substituted as one argv element, never
//!    through a shell), an optional stdin payload for line protocols, and
//!    the harness environment;
//! 2. the engine ([`SpawnPlan::exec_command`]) writes an argv-safe runner
//!    script and the stdin payload into the environment workspace, then
//!    runs the plan through the sandbox exec route and streams its output
//!    back;
//! 3. each stdout line is parsed by the adapter into the platform's run
//!    event taxonomy (codex-rs's `thread/turn/item.*` vocabulary, ADR-0011)
//!    — unknown shapes flow through as `log` events, never dropped;
//! 4. the exit event ends the stream.
//!
//! **Documented limitation:** the one-shot stdin payload cannot answer an
//! agent's reverse requests (ACP's client-side `fs/read_text_file`,
//! elicitation; pi's interactive round-trips) — an agent that blocks on one
//! runs to the exec timeout instead. The sandbox exec route carries no
//! interactive stdin yet; when it does, the engine's pipe half becomes a
//! live bridge with no adapter changes. The interactive path in the
//! platform is the ours-harness session API ([`ours::HarnessApiClient`]).
//!
//! # The ours harness
//!
//! [`ours::HarnessApiClient`] drives our own runtime over its session API
//! (`POST /v0/sessions`, `POST /v0/sessions/{id}/messages`) with the
//! delegated agent token — no process is spawned; the harness daemon holds
//! the loop. The session API is being built in parallel in
//! `aioverload-harness` against the same floorplan contract; the client
//! codes against that contract and the integration tests stub it at the
//! HTTP boundary.

use std::collections::BTreeMap;

use aioverload_shared::SharedResult;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{HarnessEntry, HarnessProfile};
use crate::state::RunEvent;

pub mod acp;
pub mod claude;
pub mod codex;
pub mod nats;
pub mod ours;
pub mod pi;

/// The runner directory inside the environment workspace.
pub const LAUNCHER_DIR: &str = ".aioverload/launcher";

/// The runner script name inside [`LAUNCHER_DIR`].
pub const RUNNER_SCRIPT: &str = "run.sh";

/// The stdin payload name inside [`LAUNCHER_DIR`].
pub const STDIN_PAYLOAD: &str = "stdin.jsonl";

/// The follow-up payload name inside [`LAUNCHER_DIR`] — the request sent
/// once the agent's session id appears in the output.
pub const FOLLOWUP_PAYLOAD: &str = "prompt.jsonl";

/// The workspace path inside every sandbox environment (the sandbox's own
/// constant, mirrored).
pub const WORKSPACE: &str = "/workspace";

/// The adapter kinds the registry dispatches on — the catalog entry's
/// `kind` field, data driving code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessKind {
    /// Our own harness, driven over its session API.
    Ours,
    /// Any harness speaking the Agent Client Protocol — the universal
    /// adapter, zero custom code.
    Acp,
    /// Claude Code's headless stream-json mode.
    ClaudeCli,
    /// Codex CLI's `exec --json` mode.
    CodexCli,
    /// Pi's `--mode rpc` line protocol.
    PiRpc,
}

impl HarnessKind {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            HarnessKind::Ours => "ours",
            HarnessKind::Acp => "acp",
            HarnessKind::ClaudeCli => "claude-cli",
            HarnessKind::CodexCli => "codex-cli",
            HarnessKind::PiRpc => "pi-rpc",
        }
    }

    /// Parses the wire name.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind name.
    pub fn parse(raw: &str) -> SharedResult<Self> {
        match raw {
            "ours" => Ok(HarnessKind::Ours),
            "acp" => Ok(HarnessKind::Acp),
            "claude-cli" => Ok(HarnessKind::ClaudeCli),
            "codex-cli" => Ok(HarnessKind::CodexCli),
            "pi-rpc" => Ok(HarnessKind::PiRpc),
            other => Err(format!("unknown harness adapter kind `{other}`").into()),
        }
    }
}

/// Everything an adapter needs to plan one launch.
#[derive(Debug, Clone)]
pub struct LaunchInputs<'a> {
    /// The harness catalog entry.
    pub entry: &'a HarnessEntry,
    /// The launch profile (layered config).
    pub profile: &'a HarnessProfile,
    /// The task prompt.
    pub prompt: &'a str,
    /// The working directory inside the environment.
    pub cwd: &'a str,
    /// The run id, for request correlation ids.
    pub run_id: Uuid,
}

/// The spawn plan an adapter builds from catalog data: what runs, what it
/// reads on stdin, and which environment it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnPlan {
    /// The full argv, prompt substituted as one element — passed to the
    /// sandbox exec route verbatim, never through a shell string.
    pub cmd: Vec<String>,
    /// The stdin payload (a line protocol's whole request script), when the
    /// kind speaks one.
    pub stdin: Option<String>,
    /// A second stdin payload sent after the first `sessionId` appears in
    /// the output — the ACP `session/prompt` request, with
    /// [`acp::SESSION_PLACEHOLDER`] where the agent's session id goes. The
    /// runner script performs the correlation (see [`Self::runner_script`]).
    pub stdin_after_session: Option<String>,
    /// Environment variables exported for the harness process by the
    /// runner script (catalog + profile env merged; credentials ride the
    /// config layering).
    pub env: BTreeMap<String, String>,
}

impl SpawnPlan {
    /// The runner script body for this plan: export lines (shell-quoted),
    /// then one of three tails — plain `exec "$@"`, a stdin pipe, or the
    /// ACP driver that correlates the session id. The argv never appears in
    /// the script — it rides `"$@"` from the sandbox exec call, so the
    /// prompt is never shell-parsed.
    #[must_use]
    pub fn runner_script(&self) -> String {
        let mut script = String::from("#!/bin/sh\n# written by the aioverload launcher\n");
        for (key, value) in &self.env {
            script.push_str(&format!("export {}={}\n", key, shell_quote(value)));
        }
        // the sandbox exec contract runs the script with the workspace as
        // the working directory, so payload paths resolve relative to it —
        // the same resolution in the container and in test stubs
        let dir = LAUNCHER_DIR.trim_matches('/').to_string();
        match (&self.stdin, &self.stdin_after_session) {
            (None, None) => script.push_str("exec \"$@\"\n"),
            (Some(_), None) => {
                script.push_str(&format!("exec cat \"{dir}/{STDIN_PAYLOAD}\" | \"$@\"\n"));
            }
            (Some(_), Some(_)) => {
                script.push_str(&acp_driver(&dir));
            }
            (None, Some(_)) => {
                // a follow-up without a prelude is an adapter bug; fail
                // loudly inside the environment rather than hang
                script.push_str(
                    "echo 'the spawn plan carries a follow-up without a prelude' >&2\nexit 64\n",
                );
            }
        }
        script
    }

    /// The sandbox exec invocation that runs this plan: the runner script
    /// with the harness argv behind it — the argv rides `"$@"` inside the
    /// script, so the prompt is never shell-parsed.
    #[must_use]
    pub fn exec_command(&self) -> Vec<String> {
        let mut cmd = vec![
            "sh".to_string(),
            format!(
                "{WORKSPACE}/{}/{}",
                LAUNCHER_DIR.trim_start_matches('/'),
                RUNNER_SCRIPT
            ),
        ];
        cmd.extend(self.cmd.iter().cloned());
        cmd
    }
}

/// The ACP driver tail: a fifo held open by a long-lived writer feeds the
/// agent's stdin across separate writes; the relayed output is scanned for
/// the agent's session id; the follow-up request is substituted and sent;
/// killing the holder closes stdin — the protocol's orderly shutdown. All
/// static text: no caller data ever appears in the script.
#[must_use]
pub fn acp_driver(dir: &str) -> String {
    format!(
        r#"IN="{dir}/acp.in"
OUT="{dir}/acp.out"
rm -f "$IN" "$OUT"
mkfifo "$IN"
: > "$OUT"
# a long-lived writer holds the fifo open, so the reader never sees EOF between writes
sleep 86400 > "$IN" &
HOLDER=$!
# the agent: stdin from the fifo, stdout and stderr recorded to the output file
( cat "$IN" | exec "$@" > "$OUT" 2>&1 ) &
AGENT=$!
# feed the prelude (initialize + session/new)
cat "{dir}/{STDIN_PAYLOAD}" > "$IN"
# wait for the agent's session id in its session/new response
SESSION=""
I=0
while [ "$I" -lt 150 ]; do
    SESSION=$(grep -oE '"sessionId" *: *"[A-Za-z0-9_.-]+"' "$OUT" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    [ -n "$SESSION" ] && break
    I=$((I+1))
    sleep 1
done
if [ -n "$SESSION" ]; then
    sed "s/{placeholder}/$SESSION/" "{dir}/{FOLLOWUP_PAYLOAD}" > "$IN"
fi
# closing stdin is the orderly shutdown: the holder's death gives the reader its EOF
kill "$HOLDER" 2>/dev/null
wait "$AGENT"
CODE=$?
# the pipe is one-shot: the agent's whole transcript replays once, in order
cat "$OUT"
exit "$CODE"
"#,
        placeholder = acp::SESSION_PLACEHOLDER,
    )
}

/// Single-quotes a value for the runner script: every `'` becomes `'\''` —
/// the only characters a single-quoted shell literal cannot carry are
/// escaped, so no value can break out of its quotes.
#[must_use]
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// One adapter: builds the spawn plan for its kind and parses its output
/// protocol into the run event taxonomy. Both halves are pure — the shared
/// engine ([`SpawnPlan::exec_command`]) does the I/O, so adapters
/// unit-test without a sandbox.
pub trait HarnessAdapter: Send + Sync {
    /// The kind this adapter drives.
    fn kind(&self) -> HarnessKind;

    /// Builds the spawn plan from the catalog entry and the profile.
    ///
    /// # Errors
    ///
    /// Returns an error when the catalog entry and the profile do not
    /// compose into a runnable plan (missing command, a `{prompt}` slot the
    /// kind does not define, a profile narrowing an unknown field).
    fn plan(&self, inputs: &LaunchInputs) -> SharedResult<SpawnPlan>;

    /// Parses one output line into run events. Unknown shapes flow through
    /// as `log` events — data is never dropped — so this never fails.
    fn parse_line(&self, line: &str, out: &mut Vec<RunEvent>);
}

/// The registry: the adapter for one kind — the catalog's dispatch point.
///
/// # Errors
///
/// Returns an error for an unknown kind (a catalog entry naming an adapter
/// this build does not carry).
pub fn adapter_for(kind: HarnessKind) -> SharedResult<&'static dyn HarnessAdapter> {
    const ACP: acp::AcpAdapter = acp::AcpAdapter;
    const CLAUDE: claude::ClaudeAdapter = claude::ClaudeAdapter;
    const CODEX: codex::CodexAdapter = codex::CodexAdapter;
    const PI: pi::PiAdapter = pi::PiAdapter;
    match kind {
        HarnessKind::Acp => Ok(&ACP),
        HarnessKind::ClaudeCli => Ok(&CLAUDE),
        HarnessKind::CodexCli => Ok(&CODEX),
        HarnessKind::PiRpc => Ok(&PI),
        // ours is driven by the session API, not a spawn plan
        HarnessKind::Ours => {
            Err("the ours harness runs through its session API, not a spawn plan".into())
        }
    }
}

/// Composes the final argv and the merged environment from the catalog
/// entry and the profile: the catalog `command`, the catalog `args` with
/// `{prompt}` substituted (when `prompt_in_args`), then the profile's
/// `extra_args`; the env maps merge, the profile winning per key.
///
/// # Errors
///
/// Returns an error when the entry carries no command, or the prompt slot
/// policy is violated (`{prompt}` missing where the kind needs it, present
/// where the kind speaks stdin instead).
pub(crate) fn compose_argv(
    entry: &HarnessEntry,
    profile: &HarnessProfile,
    prompt: &str,
    prompt_in_args: bool,
) -> SharedResult<(Vec<String>, BTreeMap<String, String>)> {
    if entry.command.trim().is_empty() {
        return Err(format!("the harness `{}` names no command to spawn", entry.id).into());
    }
    let mut cmd = vec![entry.command.clone()];
    for arg in &entry.args {
        if arg == "{prompt}" {
            if !prompt_in_args {
                return Err(format!(
                    "the harness `{}` carries a {{prompt}} slot but its kind speaks the prompt over stdin",
                    entry.id
                )
                .into());
            }
            cmd.push(prompt.to_string());
        } else {
            cmd.push(arg.clone());
        }
    }
    if prompt_in_args && !entry.args.iter().any(|arg| arg == "{prompt}") {
        return Err(format!(
            "the harness `{}` declares no {{prompt}} slot for a kind that passes the prompt as an argument",
            entry.id
        )
        .into());
    }
    cmd.extend(profile.extra_args.iter().cloned());
    let mut env = entry.env.clone();
    for (key, value) in &profile.env {
        env.insert(key.clone(), value.clone());
    }
    Ok((cmd, env))
}

/// One item of a run's output stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamItem {
    /// One parsed run event.
    Event(RunEvent),
    /// The stream ended: the exit code (when a process ran) and the error
    /// (when the engine failed mid-flight).
    End {
        /// The harness process exit code, when there was one.
        exit_code: Option<i32>,
        /// Why the stream ended without an exit, when it did.
        error: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_roundtrip_the_wire() -> SharedResult<()> {
        for kind in [
            HarnessKind::Ours,
            HarnessKind::Acp,
            HarnessKind::ClaudeCli,
            HarnessKind::CodexCli,
            HarnessKind::PiRpc,
        ] {
            assert_eq!(HarnessKind::parse(kind.as_str())?, kind);
        }
        assert!(HarnessKind::parse("nope").is_err());
        Ok(())
    }

    #[test]
    fn the_registry_dispatches_by_kind() -> SharedResult<()> {
        assert_eq!(adapter_for(HarnessKind::Acp)?.kind(), HarnessKind::Acp);
        assert_eq!(
            adapter_for(HarnessKind::ClaudeCli)?.kind(),
            HarnessKind::ClaudeCli
        );
        assert_eq!(
            adapter_for(HarnessKind::CodexCli)?.kind(),
            HarnessKind::CodexCli
        );
        assert_eq!(adapter_for(HarnessKind::PiRpc)?.kind(), HarnessKind::PiRpc);
        assert!(adapter_for(HarnessKind::Ours).is_err());
        Ok(())
    }

    #[test]
    fn shell_quoting_never_breaks_out() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(
            shell_quote("a'; rm -rf /; 'b"),
            "'a'\\''; rm -rf /; '\\''b'"
        );
        // the quoted form is inert inside the script's single quotes
        let nasty = "$(rm -rf /) `x` \\n";
        assert!(shell_quote(nasty).starts_with('\''));
    }

    #[test]
    fn the_runner_script_pipes_stdin_only_when_there_is_one() {
        let with_stdin = SpawnPlan {
            cmd: vec!["kimi".into(), "acp".into()],
            stdin: Some("{\"jsonrpc\":\"2.0\"}".into()),
            stdin_after_session: None,
            env: BTreeMap::from([("KEY".to_string(), "value'quoted".to_string())]),
        };
        let script = with_stdin.runner_script();
        assert!(script.contains("export KEY='value'\\''quoted'"));
        assert!(script.contains("exec cat \".aioverload/launcher/stdin.jsonl\" | \"$@\""));
        assert!(
            !script.contains("kimi"),
            "the argv never appears in the script"
        );

        let without_stdin = SpawnPlan {
            cmd: vec!["claude".into()],
            stdin: None,
            stdin_after_session: None,
            env: BTreeMap::new(),
        };
        let script = without_stdin.runner_script();
        assert!(script.contains("exec \"$@\""));
    }

    /// The ACP driver tail: fifo + holder + session-id correlation + the
    /// placeholder substitution — all static, no argv, no caller data.
    #[test]
    fn the_acp_driver_correlates_the_session_id() {
        let plan = SpawnPlan {
            cmd: vec!["kimi".into(), "acp".into()],
            stdin: Some("prelude".into()),
            stdin_after_session: Some("prompt with @SESSION_ID@".into()),
            env: BTreeMap::new(),
        };
        let script = plan.runner_script();
        assert!(script.contains("mkfifo \"$IN\""));
        assert!(script.contains("sleep 86400 > \"$IN\" &"));
        assert!(script.contains("grep -oE '\"sessionId\" *: *\"[A-Za-z0-9_.-]+\"'"));
        assert!(script.contains("sed \"s/@SESSION_ID@/$SESSION/\""));
        assert!(script.contains("kill \"$HOLDER\""));
        assert!(
            !script.contains("kimi"),
            "the argv never appears in the script"
        );
        assert!(
            !script.contains("prompt with"),
            "no payload appears in the script"
        );
    }

    /// The catalog args compose with the profile into the final argv — the
    /// prompt substitutes as one argv element.
    #[test]
    fn plans_substitute_the_prompt_as_one_argv_element() -> SharedResult<()> {
        use crate::config::HarnessProfile;
        let entry = HarnessEntry {
            id: "claude-code".into(),
            name: "Claude Code".into(),
            description: String::new(),
            kind: HarnessKind::ClaudeCli,
            protocol: "claude-stream-json".into(),
            command: "claude".into(),
            args: vec![
                "-p".into(),
                "{prompt}".into(),
                "--bare".into(),
                "--output-format".into(),
                "stream-json".into(),
            ],
            env: BTreeMap::new(),
            capabilities: Vec::new(),
        };
        let profile = HarnessProfile {
            extra_args: vec!["--model".into(), "sonnet".into()],
            ..HarnessProfile::default()
        };
        let inputs = LaunchInputs {
            entry: &entry,
            profile: &profile,
            prompt: "do the thing; rm -rf /",
            cwd: WORKSPACE,
            run_id: Uuid::now_v7(),
        };
        let plan = adapter_for(HarnessKind::ClaudeCli)?.plan(&inputs)?;
        assert_eq!(
            plan.cmd,
            [
                "claude".to_string(),
                "-p".to_string(),
                "do the thing; rm -rf /".to_string(),
                "--bare".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
                "--model".to_string(),
                "sonnet".to_string(),
            ]
        );
        assert!(plan.stdin.is_none());
        Ok(())
    }
}
