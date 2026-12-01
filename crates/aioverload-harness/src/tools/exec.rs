//! The built-in shell tool: runs commands in the session sandbox
//! environment and returns the combined output with the exit code.
//!
//! The harness daemon is designed to live inside a sandbox environment
//! (its container *is* the sandbox), so round 1 runs commands in its own
//! environment through `tokio::process`, confined to the session
//! workspace, under a wall-clock timeout. The plan's end-state — calling
//! the sandbox daemon's `POST /v0/envs/:id/exec` API over HTTP — is the
//! fast-follow once the launcher's sandbox client library lands; the
//! deviation is documented in the round report.

use std::time::Duration;

use tokio::process::Command;

use super::ToolOutput;

/// Runs one command from a tool call's arguments: `{"cmd": ["ls", "-la"],
/// "working_dir": "sub"}`. The working directory, when given, is
/// workspace-relative. Output is `stdout` and `stderr` combined, followed
/// by the exit line; a timeout ends the call with an error result.
///
/// # Errors
///
/// Never returns `Err`: a failed spawn or timeout is an error
/// [`ToolOutput`], honestly fed back to the model.
pub async fn run_command(
    arguments: &serde_json::Value,
    workspace_root: &std::path::Path,
    timeout_secs: u64,
) -> ToolOutput {
    let Some(cmd) = arguments.get("cmd").and_then(|cmd| cmd.as_array()) else {
        return ToolOutput::error("the exec tool needs a `cmd` array argument");
    };
    let argv: Vec<&str> = cmd
        .iter()
        .filter_map(|part| part.as_str())
        .collect::<Vec<_>>();
    if argv.is_empty() {
        return ToolOutput::error("the exec tool needs a non-empty `cmd` array");
    }
    if argv.len() != cmd.len() {
        return ToolOutput::error("the exec tool's `cmd` must be an array of strings");
    }
    let working_dir = match arguments.get("working_dir").and_then(|d| d.as_str()) {
        None => None,
        Some(dir) => match crate::tools::files::resolve_confined(dir, workspace_root) {
            Ok(path) => Some(path),
            Err(error) => return ToolOutput::error(error.to_string()),
        },
    };
    let mut command = Command::new(argv[0]);
    command
        .args(&argv[1..])
        .current_dir(working_dir.unwrap_or_else(|| workspace_root.to_path_buf()));
    let timed = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), command.output());
    match timed.await {
        Ok(Ok(output)) => {
            let mut combined = String::new();
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            combined.push_str(&String::from_utf8_lossy(&output.stdout));
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
            let status = if output.status.success() {
                "exit code: 0".to_string()
            } else {
                format!("exit code: {}", output.status.code().unwrap_or(-1))
            };
            if combined.is_empty() {
                ToolOutput::ok(status)
            } else {
                combined.push_str(&status);
                ToolOutput::ok(combined)
            }
        }
        Ok(Err(error)) => ToolOutput::error(format!("failed to run `{argv:?}`: {error}")),
        Err(_) => ToolOutput::error(format!(
            "the command `{argv:?}` did not finish within {timeout_secs}s and was terminated"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real command runs and reports its output and exit code.
    #[tokio::test]
    async fn commands_run_and_report_their_output() {
        let workspace = std::env::temp_dir().join(format!("harness-exec-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&workspace).unwrap();
        let output = run_command(
            &serde_json::json!({"cmd": ["echo", "hello tools"]}),
            &workspace,
            30,
        )
        .await;
        assert!(!output.is_error);
        assert!(output.output.contains("hello tools"), "{output:?}");
        assert!(output.output.contains("exit code: 0"), "{output:?}");
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// A failing command is honest output carrying its exit code — fed
    /// back to the model, not swallowed and not a tool failure (the tool
    /// ran; the command failed).
    #[tokio::test]
    async fn failing_commands_report_their_exit_code() {
        let workspace =
            std::env::temp_dir().join(format!("harness-exec-f-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&workspace).unwrap();
        let output = run_command(
            &serde_json::json!({"cmd": ["sh", "-c", "echo oops >&2; exit 3"]}),
            &workspace,
            30,
        )
        .await;
        assert!(
            !output.is_error,
            "the tool ran; the command failed: {output:?}"
        );
        assert!(output.output.contains("oops"), "{output:?}");
        assert!(output.output.contains("exit code: 3"), "{output:?}");
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// A hanging command times out with an honest error.
    #[tokio::test]
    async fn hanging_commands_time_out() {
        let workspace =
            std::env::temp_dir().join(format!("harness-exec-t-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&workspace).unwrap();
        let started = std::time::Instant::now();
        let output = run_command(&serde_json::json!({"cmd": ["sleep", "30"]}), &workspace, 1).await;
        assert!(output.is_error, "{output:?}");
        assert!(
            output.output.contains("did not finish within 1s"),
            "{output:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// The argument contract: `cmd` must be a non-empty array of
    /// strings; `working_dir` must stay inside the workspace.
    #[tokio::test]
    async fn the_argument_contract_bites() {
        let workspace =
            std::env::temp_dir().join(format!("harness-exec-a-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&workspace).unwrap();
        let no_cmd = run_command(&serde_json::json!({}), &workspace, 5).await;
        assert!(no_cmd.is_error && no_cmd.output.contains("`cmd` array"));
        let empty = run_command(&serde_json::json!({"cmd": []}), &workspace, 5).await;
        assert!(empty.is_error && empty.output.contains("non-empty"));
        let mixed = run_command(&serde_json::json!({"cmd": ["echo", 42]}), &workspace, 5).await;
        assert!(mixed.is_error && mixed.output.contains("array of strings"));
        let escaping = run_command(
            &serde_json::json!({"cmd": ["pwd"], "working_dir": "../outside"}),
            &workspace,
            5,
        )
        .await;
        assert!(escaping.is_error && escaping.output.contains("escapes the workspace"));
        let _ = std::fs::remove_dir_all(&workspace);
    }
}
