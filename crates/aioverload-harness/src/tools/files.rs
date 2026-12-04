//! The built-in file tools: read and write inside the session's sandbox
//! environment workspace, through the sandbox daemon's file-copy API
//! and with the caller's own bearer token.
//!
//! Both tools target the workspace of the environment the session is
//! bound to (`env_id`) at the sandbox daemon (`tools.sandbox_url`); path
//! confinement is the daemon's boundary — it refuses escapes, and the
//! refusal rides back as the tool's honest error. The local
//! `resolve_confined` path these tools served before FF2 is gone.

use base64::Engine as _;

use super::ToolOutput;

/// Reads one text file from the session's sandbox environment
/// workspace.
///
/// # Errors
///
/// Never returns `Err`: a malformed path or a failed copy is an error
/// [`ToolOutput`], honestly fed back to the model.
pub async fn read_file(
    conn: &super::SandboxConn,
    env_id: uuid::Uuid,
    arguments: &serde_json::Value,
) -> ToolOutput {
    let Some(path) = arguments.get("path").and_then(|p| p.as_str()) else {
        return ToolOutput::error("the read_file tool needs a string `path` argument");
    };
    if path.trim().is_empty() {
        return ToolOutput::error("the read_file tool needs a non-empty `path` argument");
    }
    // both transports answer the same (path, content_base64) shape
    let files: Result<Vec<(String, String)>, _> = match conn {
        super::SandboxConn::Nats(client) => client
            .copy_out(env_id, uuid::Uuid::now_v7(), vec![path.to_string()])
            .await
            .map(|files| {
                files
                    .into_iter()
                    .map(|file| (file.path, file.content_base64))
                    .collect()
            }),
        crate::tools::SandboxConn::Http(client) => client
            .copy_out(env_id, vec![path.to_string()])
            .await
            .map(|files| {
                files
                    .into_iter()
                    .map(|file| (file.path, file.content_base64))
                    .collect()
            }),
    };
    let files = match files {
        Ok(files) => files,
        Err(error) => return ToolOutput::error(format!("failed to read `{path}`: {error}")),
    };
    let Some((_, content_base64)) = files.iter().find(|(file_path, _)| file_path == path) else {
        return ToolOutput::error(format!("the sandbox returned no file for `{path}`"));
    };
    let bytes = match base64::engine::general_purpose::STANDARD.decode(content_base64) {
        Ok(bytes) => bytes,
        Err(error) => {
            return ToolOutput::error(format!(
                "the sandbox returned a malformed `{path}`: {error}"
            ));
        }
    };
    match String::from_utf8(bytes) {
        Ok(text) => ToolOutput::ok(text),
        Err(error) => ToolOutput::error(format!("the file `{path}` is not valid UTF-8: {error}")),
    }
}

/// Writes one text file inside the session's sandbox environment
/// workspace.
///
/// # Errors
///
/// Never returns `Err`: a malformed path or a failed copy is an error
/// [`ToolOutput`], honestly fed back to the model.
pub async fn write_file(
    conn: &super::SandboxConn,
    env_id: uuid::Uuid,
    arguments: &serde_json::Value,
) -> ToolOutput {
    let (Some(path), Some(content)) = (
        arguments.get("path").and_then(|p| p.as_str()),
        arguments.get("content").and_then(|c| c.as_str()),
    ) else {
        return ToolOutput::error(
            "the write_file tool needs string `path` and `content` arguments",
        );
    };
    if path.trim().is_empty() {
        return ToolOutput::error("the write_file tool needs a non-empty `path` argument");
    }
    let content_base64 = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let copied = match conn {
        super::SandboxConn::Nats(client) => {
            client
                .copy_in(
                    env_id,
                    uuid::Uuid::now_v7(),
                    vec![aioverload_sandbox::commands::CommandFile {
                        path: path.to_string(),
                        content_base64,
                    }],
                )
                .await
        }
        crate::tools::SandboxConn::Http(client) => {
            client
                .copy_in(
                    env_id,
                    vec![aioverload_sandbox::http::FilePayload {
                        path: path.to_string(),
                        content_base64,
                    }],
                )
                .await
        }
    };
    match copied {
        Ok(_) => ToolOutput::ok(format!("wrote {} bytes to `{path}`", content.len())),
        Err(error) => ToolOutput::error(format!("failed to write `{path}`: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One recorded file request, for the assertions.
    #[derive(Debug, Clone)]
    struct Seen {
        auth: String,
        path: String,
        body: serde_json::Value,
    }

    type Log = std::sync::Arc<std::sync::Mutex<Vec<Seen>>>;

    /// A stub sandbox daemon speaking exactly the file-copy contract:
    /// `POST /v0/envs/:id/files` with a direction, answering the copy
    /// response; `out` serves one programmed file.
    async fn stub(log: Log, out_file: Option<aioverload_sandbox::http::FilePayload>) -> String {
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let app = axum::Router::new().route(
            "/v0/envs/{id}/files",
            axum::routing::post(
                move |Path(_): Path<String>, request: axum::extract::Request| {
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
                                reqwest::StatusCode::OK,
                                axum::Json(serde_json::json!({"copied": 1})),
                            )
                                .into_response(),
                            Some("out") => match &out_file {
                                Some(file) => (
                                    reqwest::StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "files": [{
                                            "path": file.path,
                                            "content_base64": file.content_base64,
                                        }],
                                    })),
                                )
                                    .into_response(),
                                None => (
                                    reqwest::StatusCode::NOT_FOUND,
                                    axum::Json(serde_json::json!({"error": "no such file"})),
                                )
                                    .into_response(),
                            },
                            _ => (
                                reqwest::StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({"error": "bad direction"})),
                            )
                                .into_response(),
                        }
                    }
                },
            ),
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

    /// Files round-trip through the copy API: the daemon sees the
    /// caller's bearer, the environment id and the base64 payload; the
    /// read decodes back to the written text.
    #[tokio::test]
    async fn files_write_and_read_back() {
        let log: Log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let env_id = uuid::Uuid::now_v7();
        let token = format!("v4.public.test-token-{}", uuid::Uuid::now_v7());
        let file = aioverload_sandbox::http::FilePayload {
            path: "notes.txt".to_string(),
            content_base64: base64::engine::general_purpose::STANDARD.encode("hello files"),
        };
        let base = stub(log.clone(), Some(file)).await;
        let client = client(&base, &token);

        let written = write_file(
            &client,
            env_id,
            &serde_json::json!({"path": "notes.txt", "content": "hello files"}),
        )
        .await;
        assert!(!written.is_error, "{written:?}");
        assert!(written.output.contains("wrote 11 bytes"), "{written:?}");

        let read = read_file(&client, env_id, &serde_json::json!({"path": "notes.txt"})).await;
        assert!(!read.is_error, "{read:?}");
        assert_eq!(read.output, "hello files");

        let seen = log.lock().expect("the log");
        assert_eq!(seen.len(), 2);
        for seen in seen.iter() {
            assert_eq!(seen.auth, format!("Bearer {token}"));
            assert!(
                seen.path.ends_with(&format!("/v0/envs/{env_id}/files")),
                "the call targets the session's environment: {}",
                seen.path
            );
        }
        assert_eq!(seen[0].body["direction"], "in");
        assert_eq!(seen[0].body["files"][0]["path"], "notes.txt");
        assert_eq!(
            seen[0].body["files"][0]["content_base64"],
            base64::engine::general_purpose::STANDARD.encode("hello files")
        );
        assert_eq!(seen[1].body["direction"], "out");
        assert_eq!(seen[1].body["paths"], serde_json::json!(["notes.txt"]));
        // confidentiality: the answers never carry the token
        assert!(!written.output.contains(&token) && !read.output.contains(&token));
    }

    /// Failures are honest tool errors naming what failed.
    #[tokio::test]
    async fn failures_are_honest() {
        let log: Log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let base = stub(log, None).await;
        let client = client(&base, "any-token");
        let env_id = uuid::Uuid::now_v7();

        let missing = read_file(&client, env_id, &serde_json::json!({"path": "gone.txt"})).await;
        assert!(missing.is_error, "{missing:?}");
        assert!(
            missing.output.contains("no such file"),
            "the daemon's message rides through: {missing:?}"
        );

        let no_path = read_file(&client, env_id, &serde_json::json!({})).await;
        assert!(no_path.is_error && no_path.output.contains("`path`"));
        let no_content = write_file(&client, env_id, &serde_json::json!({"path": "x.txt"})).await;
        assert!(no_content.is_error && no_content.output.contains("`content`"));
    }
}
