//! The built-in shell tool: runs a command in the session's sandbox
//! environment through the sandbox daemon's collected exec API, with
//! the caller's own bearer token, and reports the combined output with
//! the exit code.
//!
//! The command executes inside the environment the session is bound to
//! (`env_id`), at the sandbox daemon (`tools.sandbox_url`), and the
//! daemon's guard decides for the presented credential — a delegated
//! agent's token acts as its delegator there (ADR-0012). The local
//! `tokio::process` path this tool served before FF2 is gone: one
//! execution surface, the sandbox's.

use super::ToolOutput;

/// Runs one command from a tool call's arguments: `{"cmd": ["ls",
/// "-la"]}`. The command runs in the session's environment — over the
/// sandbox's NATS command face (a fresh proof minted from the caller's
/// bearer) or its HTTP API, per the configured transport; output is
/// `stdout` and `stderr` combined, followed by the exit line. A nonzero
/// exit is honest output carrying its code — the tool ran; the command
/// failed — never a tool error.
///
/// # Errors
///
/// Never returns `Err`: a malformed command or a failed call is an
/// error [`ToolOutput`], honestly fed back to the model.
pub async fn run_command(
    conn: &super::SandboxConn,
    env_id: uuid::Uuid,
    arguments: &serde_json::Value,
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
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let outcome = match conn {
        super::SandboxConn::Nats(client) => {
            client
                .exec(env_id, uuid::Uuid::now_v7(), argv.clone(), None)
                .await
        }
        crate::tools::SandboxConn::Http(client) => client.exec(env_id, argv.clone()).await,
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            return ToolOutput::error(format!("the sandbox exec of `{argv:?}` failed: {error}"));
        }
    };
    let mut combined = String::new();
    combined.push_str(&String::from_utf8_lossy(&outcome.stdout));
    combined.push_str(&String::from_utf8_lossy(&outcome.stderr));
    let status = if outcome.exit_code == 0 {
        "exit code: 0".to_string()
    } else {
        format!("exit code: {}", outcome.exit_code)
    };
    if combined.is_empty() {
        ToolOutput::ok(status)
    } else {
        combined.push_str(&status);
        ToolOutput::ok(combined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One recorded request, for the assertions.
    #[derive(Debug, Clone)]
    struct Seen {
        auth: String,
        path: String,
        body: serde_json::Value,
    }

    type Log = std::sync::Arc<std::sync::Mutex<Vec<Seen>>>;

    /// A stub sandbox daemon speaking exactly the collected exec
    /// contract: `POST /v0/envs/:id/exec` answers the NDJSON event
    /// stream, and records the Authorization header for the
    /// confidentiality proof.
    async fn stub(log: Log, status: reqwest::StatusCode) -> String {
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let app = axum::Router::new().route(
            "/v0/envs/{id}/exec",
            axum::routing::post(move |Path(_): Path<String>, request: axum::extract::Request| {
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
                    if status == reqwest::StatusCode::OK {
                        (
                            status,
                            [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
                            "{\"type\":\"stdout\",\"text\":\"hello \"}\n{\"type\":\"stderr\",\"text\":\"oops\"}\n{\"type\":\"exit\",\"code\":3}\n",
                        )
                            .into_response()
                    } else {
                        (
                            status,
                            axum::Json(serde_json::json!({"error": "no such environment"})),
                        )
                            .into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn client(base: &str, token: &str) -> crate::tools::SandboxConn {
        crate::tools::SandboxConn::Http(
            aioverload_sandbox::SandboxClient::with_bearer_token(base, token).unwrap(),
        )
    }

    /// A command runs through the collected exec API: the daemon sees
    /// the caller's bearer and the environment id, and the tool reports
    /// the combined output with the exit code.
    #[tokio::test]
    async fn commands_run_with_the_callers_token() {
        let log: Log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let base = stub(log.clone(), reqwest::StatusCode::OK).await;
        let token = format!("v4.public.test-token-{}", uuid::Uuid::now_v7());
        let client = client(&base, &token);
        let env_id = uuid::Uuid::now_v7();

        let output = run_command(
            &client,
            env_id,
            &serde_json::json!({"cmd": ["echo", "hello"]}),
        )
        .await;
        assert!(!output.is_error, "{output:?}");
        assert!(output.output.contains("hello oops"), "{output:?}");
        assert!(output.output.contains("exit code: 3"), "{output:?}");

        let seen = log.lock().expect("the log");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].auth, format!("Bearer {token}"));
        assert!(
            seen[0].path.ends_with(&format!("/v0/envs/{env_id}/exec")),
            "the call targets the session's environment: {}",
            seen[0].path
        );
        assert_eq!(seen[0].body["cmd"], serde_json::json!(["echo", "hello"]));
        // confidentiality: the tool's output never carries the token
        assert!(!output.output.contains(&token), "{output:?}");
    }

    /// A failing command is honest output, not a tool error; a failing
    /// daemon is an error naming the call.
    #[tokio::test]
    async fn failures_are_honest() {
        let log: Log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let base = stub(log, reqwest::StatusCode::NOT_FOUND).await;
        let client = client(&base, "any-token");
        let env_id = uuid::Uuid::now_v7();

        let missing = run_command(&client, env_id, &serde_json::json!({"cmd": ["ls"]})).await;
        assert!(missing.is_error, "{missing:?}");
        assert!(
            missing.output.contains("no such environment"),
            "the daemon's message rides through: {missing:?}"
        );

        let no_cmd = run_command(&client, env_id, &serde_json::json!({})).await;
        assert!(no_cmd.is_error && no_cmd.output.contains("`cmd` array"));
        let empty = run_command(&client, env_id, &serde_json::json!({"cmd": []})).await;
        assert!(empty.is_error && empty.output.contains("non-empty"));
        let mixed = run_command(&client, env_id, &serde_json::json!({"cmd": ["echo", 42]})).await;
        assert!(mixed.is_error && mixed.output.contains("array of strings"));
    }
}
