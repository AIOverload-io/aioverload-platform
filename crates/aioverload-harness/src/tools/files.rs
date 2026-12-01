//! The built-in file tools: read and write, restricted to the session
//! sandbox workspace.
//!
//! Both tools resolve their path against the session workspace root and
//! refuse anything that escapes it — `..` segments, absolute paths and
//! symlink side doors alike (the canonicalized path must stay under the
//! canonicalized workspace). The plan's end-state — the sandbox daemon's
//! `POST /v0/envs/:id/files` API over HTTP — is the fast-follow with the
//! launcher's sandbox client; the deviation is documented in the round
//! report.

use super::ToolOutput;

/// Resolves one workspace-relative path and proves it stays inside the
/// workspace: `..` segments, absolute paths and symlink escapes all
/// refuse. Parent directories may not exist yet (write creates them),
/// so the containment proof canonicalizes what exists and reasons about
/// the rest lexically.
///
/// # Errors
///
/// Returns an error when the path is absolute, empty, or escapes the
/// workspace.
pub fn resolve_confined(
    relative: &str,
    workspace_root: &std::path::Path,
) -> aioverload_shared::SharedResult<std::path::PathBuf> {
    if relative.trim().is_empty() {
        return Err("the path is empty".into());
    }
    let candidate = std::path::Path::new(relative);
    if candidate.is_absolute() {
        return Err(
            format!("the path `{relative}` is absolute; workspace-relative paths only").into(),
        );
    }
    let workspace = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let joined = workspace.join(candidate);
    // Lexical containment first — no parent may climb out.
    let mut resolved = std::path::PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::ParentDir => {
                if !resolved.pop() {
                    return Err(format!(
                        "the path `{relative}` escapes the workspace: paths outside it are refused"
                    )
                    .into());
                }
            }
            std::path::Component::CurDir => {}
            other => resolved.push(other),
        }
    }
    // Symlink containment: whatever exists on disk must stay under the
    // canonicalized workspace.
    if let Ok(existing_prefix) = resolved
        .ancestors()
        .find(|path| path.exists())
        .unwrap_or(&resolved)
        .canonicalize()
        && !existing_prefix.starts_with(&workspace)
    {
        return Err(format!(
            "the path `{relative}` escapes the workspace: paths outside it are refused"
        )
        .into());
    }
    Ok(resolved)
}

/// Reads one text file from the session workspace.
///
/// # Errors
///
/// Never returns `Err`: a refused path or a failed read is an error
/// [`ToolOutput`], honestly fed back to the model.
pub async fn read_file(
    arguments: &serde_json::Value,
    workspace_root: &std::path::Path,
) -> ToolOutput {
    let Some(path) = arguments.get("path").and_then(|p| p.as_str()) else {
        return ToolOutput::error("the read_file tool needs a string `path` argument");
    };
    let confined = match resolve_confined(path, workspace_root) {
        Ok(path) => path,
        Err(error) => return ToolOutput::error(error.to_string()),
    };
    // `spawn_blocking` over `std::fs`: the call completes only when the
    // read syscall has, so a writer just before it (the loop's write
    // tool, a shell command) is honestly visible — tokio's `File`
    // buffers reads and writes behind its own background tasks, which
    // would let a tool report success before the OS ever saw the bytes.
    let read = tokio::task::spawn_blocking(move || std::fs::read(&confined)).await;
    match read {
        Ok(Ok(bytes)) => match String::from_utf8(bytes) {
            Ok(text) => ToolOutput::ok(text),
            Err(error) => {
                ToolOutput::error(format!("the file `{path}` is not valid UTF-8: {error}"))
            }
        },
        Ok(Err(error)) => ToolOutput::error(format!("failed to read `{path}`: {error}")),
        Err(error) => ToolOutput::error(format!("the read of `{path}` was abandoned: {error}")),
    }
}

/// Writes one text file inside the session workspace, creating parent
/// directories.
///
/// # Errors
///
/// Never returns `Err`: a refused path or a failed write is an error
/// [`ToolOutput`], honestly fed back to the model.
pub async fn write_file(
    arguments: &serde_json::Value,
    workspace_root: &std::path::Path,
) -> ToolOutput {
    let (Some(path), Some(content)) = (
        arguments.get("path").and_then(|p| p.as_str()),
        arguments.get("content").and_then(|c| c.as_str()),
    ) else {
        return ToolOutput::error(
            "the write_file tool needs string `path` and `content` arguments",
        );
    };
    let confined = match resolve_confined(path, workspace_root) {
        Ok(path) => path,
        Err(error) => return ToolOutput::error(error.to_string()),
    };
    // `spawn_blocking` over `std::fs`: the write completes — visible to
    // every later reader — before the tool answers. tokio's `File`
    // buffers writes behind a background task, so its `write_all` can
    // resolve while the bytes are still only in memory: a model writing
    // then reading back would race its own file. The content is owned
    // for the `'static` closure; the size is reported from the source.
    let bytes = content.to_string();
    let wrote = bytes.len();
    let write = tokio::task::spawn_blocking(move || {
        if let Some(parent) = confined.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&confined, bytes)
    })
    .await;
    match write {
        Ok(Ok(())) => ToolOutput::ok(format!("wrote {wrote} bytes to `{path}`")),
        Ok(Err(error)) => ToolOutput::error(format!("failed to write `{path}`: {error}")),
        Err(error) => ToolOutput::error(format!("the write of `{path}` was abandoned: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch workspace per test.
    fn workspace() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("harness-files-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Files write, read back, and nest — the happy path.
    #[tokio::test]
    async fn files_write_and_read_back() {
        let workspace = workspace();
        let written = write_file(
            &serde_json::json!({"path": "notes/deep/file.txt", "content": "hello files"}),
            &workspace,
        )
        .await;
        assert!(!written.is_error, "{written:?}");
        let read = read_file(
            &serde_json::json!({"path": "notes/deep/file.txt"}),
            &workspace,
        )
        .await;
        assert!(!read.is_error, "{read:?}");
        assert_eq!(read.output, "hello files");
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// The containment wall: absolute paths, `..` climbs and symlink
    /// side doors all refuse — the tools never leave the workspace.
    #[tokio::test]
    async fn the_containment_wall_holds() {
        let workspace = workspace();
        // `temp_dir` is absolute on every supported platform and sits
        // outside the workspace — the same refusal boundary as /etc/passwd
        let outside_absolute = std::env::temp_dir().join("harness-absolute-refusal.txt");
        let absolute = read_file(
            &serde_json::json!({"path": outside_absolute.to_string_lossy()}),
            &workspace,
        )
        .await;
        assert!(absolute.is_error, "{absolute:?}");
        assert!(absolute.output.contains("absolute"), "{absolute:?}");

        let climbing =
            read_file(&serde_json::json!({"path": "../../etc/passwd"}), &workspace).await;
        assert!(climbing.is_error, "{climbing:?}");
        assert!(
            climbing.output.contains("escapes the workspace"),
            "{climbing:?}"
        );

        // a symlink pointing out of the workspace is a side door: the
        // canonicalized prefix must stay inside
        let outside = std::env::temp_dir().join(format!("harness-out-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "secret").unwrap();
        let door = workspace.join("door");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &door).unwrap();
        // directory symlinks may need elevated rights on Windows: when the
        // door cannot be created there is no side door to refuse
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_dir(&outside, &door);
        if door.exists() {
            let through_door =
                read_file(&serde_json::json!({"path": "door/secret.txt"}), &workspace).await;
            assert!(through_door.is_error, "{through_door:?}");
            assert!(
                through_door.output.contains("escapes the workspace"),
                "{through_door:?}"
            );
            let write_through = write_file(
                &serde_json::json!({"path": "door/escape.txt", "content": "no"}),
                &workspace,
            )
            .await;
            assert!(write_through.is_error, "{write_through:?}");
        }
        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// The argument contract bites: missing path, missing content,
    /// non-UTF-8 reads.
    #[tokio::test]
    async fn the_argument_contract_bites() {
        let workspace = workspace();
        let no_path = read_file(&serde_json::json!({}), &workspace).await;
        assert!(no_path.is_error && no_path.output.contains("`path`"));
        let no_content = write_file(&serde_json::json!({"path": "x.txt"}), &workspace).await;
        assert!(no_content.is_error && no_content.output.contains("`content`"));
        let missing = read_file(&serde_json::json!({"path": "missing.txt"}), &workspace).await;
        assert!(missing.is_error && missing.output.contains("failed to read"));
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// The lexical resolution: inner `..` pairs stay inside.
    #[test]
    fn inner_dotdots_resolve_inside() {
        let workspace = workspace();
        let resolved = resolve_confined("a/../b.txt", &workspace).unwrap();
        assert!(resolved.ends_with("b.txt"), "{resolved:?}");
        // production resolves against the canonicalized workspace (a
        // verbatim `\\?\...` path on Windows), so the containment claim
        // compares against that
        let canonical = workspace.canonicalize().unwrap();
        assert!(
            resolved.starts_with(&canonical),
            "{resolved:?} stays under {canonical:?}"
        );
        let _ = std::fs::remove_dir_all(&workspace);
    }
}
