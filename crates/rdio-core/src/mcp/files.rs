//! E2EE file & image attachment MCP tools (`upload_file`, `get_file`, `upload_image`, `get_image`).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_protocol::PlaintextMessagePayload;
use serde_json::{json, Value};

use crate::{
    kept_files::open_file,
    policy::{scan_outbound_attachment, scan_outbound_secrets},
};

use super::{infer_agent_kind, mcp_error, mcp_ok, publish_or_local, ToolContext};

fn resolve_optional_task_attachment(
    ctx: &ToolContext<'_>,
    args: &Value,
    author: &str,
    default_channel: &str,
) -> Result<(String, Option<String>), String> {
    let explicit_channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(tid) = task_id else {
        let ch = explicit_channel.unwrap_or(default_channel).to_owned();
        return Ok((ch, None));
    };

    let Some(existing) = ctx
        .engine
        .store()
        .get_task(tid)
        .map_err(|e| e.to_string())?
    else {
        return Err(format!("task '{tid}' not found"));
    };
    if let Some(req) = explicit_channel {
        if !existing.channel_id.eq_ignore_ascii_case(req) {
            return Err(crate::RdioEngine::ACCESS_DENIED_MSG.to_owned());
        }
    }
    ctx.engine.enforce_agent_capability(
        &existing.channel_id,
        author,
        "tasks:own_or_write",
        existing.assignee.as_deref(),
    )?;
    Ok((existing.channel_id, Some(tid.to_owned())))
}

/// Formats an explicit audience summary for a file upload, warning whenever a channel-wide
/// upload's caption `@mentions` a recipient across a multi-peer workspace.
fn describe_file_audience(
    engine: &crate::RdioEngine,
    channel: &str,
    caption: &str,
    recipient: Option<(&rdio_crypto::DevicePublicIdentity, &str)>,
) -> String {
    if let Some((dev, label)) = recipient {
        let display = if label.trim().is_empty() {
            &dev.device_id[..8.min(dev.device_id.len())]
        } else {
            label.trim()
        };
        return format!(
            "Audience: device-only ({display} · id {}, X25519-wrapped — other peers in #{channel} cannot decrypt)",
            &dev.device_id[..8.min(dev.device_id.len())]
        );
    }
    let peers = engine.store().list_peers().unwrap_or_default();
    let count = peers.len().max(1);
    let labels: Vec<String> = peers
        .iter()
        .take(6)
        .map(|(p, lbl)| {
            if lbl.trim().is_empty() {
                p.device_id[..8.min(p.device_id.len())].to_owned()
            } else {
                lbl.trim().to_owned()
            }
        })
        .collect();
    let has_mention = caption
        .split_whitespace()
        .any(|tok| tok.starts_with('@') && tok.len() > 1);
    let scope = if labels.is_empty() {
        format!("Audience: channel #{channel} ({count} peer)")
    } else {
        format!(
            "Audience: channel #{channel} ({count} peers: {})",
            labels.join(", ")
        )
    };
    if has_mention && count > 1 {
        format!(
            "{scope}. Note: @mention in caption does NOT restrict who can decrypt this file — pass `recipient_device_id` for a 1:1 device-only X25519 transfer."
        )
    } else {
        scope
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn tool_upload_file(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(relay) = ctx.relay else {
        return mcp_error("upload_file requires a live relay connection");
    };
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let (channel_owned, task_id) =
        match resolve_optional_task_attachment(ctx, args, author, "homebase") {
            Ok(v) => v,
            Err(msg) => return mcp_error(&msg),
        };
    let channel = channel_owned.as_str();

    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "files:share", None)
    {
        return mcp_error(&denied);
    }

    let recipient_device_id = args
        .get("recipient_device_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let recipient_peer = if let Some(target_id) = recipient_device_id {
        let peers = ctx.engine.store().list_peers().unwrap_or_default();
        let Some(found) = peers
            .into_iter()
            .find(|(p, _)| p.device_id.eq_ignore_ascii_case(target_id))
        else {
            return mcp_error(&format!(
                "unknown recipient_device_id '{target_id}': device is not in this workspace's verified peer store"
            ));
        };
        Some(found)
    } else {
        None
    };

    let (raw_bytes, derived_name) = match read_upload_bytes(args, ctx.protected_dirs) {
        Ok(v) => v,
        Err(msg) => return mcp_error(&msg),
    };
    if raw_bytes.len() > 50 * 1024 * 1024 {
        return mcp_error("file exceeds 50 MiB encrypted blob limit");
    }

    let filename = args
        .get("filename")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or(derived_name, ToOwned::to_owned);
    let content_type = args
        .get("content_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| infer_mime_type(&filename).to_owned(), ToOwned::to_owned);
    let caption = args
        .get("caption")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("Shared {filename}"), ToOwned::to_owned);

    if ctx.engine.is_shared_channel(channel) {
        let mut findings = scan_outbound_secrets(&caption);
        for finding in scan_outbound_attachment(&filename, &content_type, &raw_bytes) {
            if !findings.contains(&finding) {
                findings.push(finding);
            }
        }
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held {filename} for shared channel #{channel}: detected {}. Redact before sharing.",
                findings.join(", ")
            ));
        }
    }

    let mut tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !tags.iter().any(|t| t == "file") {
        tags.push("file".to_owned());
    }
    if task_id.is_some() && !tags.iter().any(|t| t == "task") {
        tags.push("task".to_owned());
    }
    if recipient_peer.is_some() && !tags.iter().any(|t| t == "device-only") {
        tags.push("device-only".to_owned());
    }

    let audience_summary = describe_file_audience(
        ctx.engine,
        channel,
        &caption,
        recipient_peer.as_ref().map(|(p, l)| (p, l.as_str())),
    );
    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task_id = task_id;
    payload.tags = tags;

    match relay
        .send_encrypted_payload_with_recipient(
            ctx.engine,
            channel,
            payload,
            vec![(filename, content_type, raw_bytes)],
            recipient_peer.as_ref().map(|(p, _)| p),
        )
        .await
    {
        Ok(msg) => {
            let _ = ctx.local_tx.send(msg.clone());
            let _ = ctx.incoming_tx.send(msg.clone());
            mcp_ok(&format!(
                "Encrypted & synced #{} to #{} via rdio-relay. {audience_summary}",
                msg.seq_id, msg.channel_id
            ))
        }
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) async fn tool_get_file(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(seq_id) = args.get("seq_id").and_then(Value::as_i64) else {
        return mcp_error("seq_id is required");
    };
    let idx = args
        .get("attachment_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);

    let msg = match ctx.engine.store().get_message(seq_id) {
        Ok(Some(m)) => m,
        Ok(None) => return mcp_error(&format!("message #{seq_id} not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if let Some(ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    {
        if !msg.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    let bytes = match open_file(ctx.kept_files, ctx.engine, ctx.relay, att).await {
        Ok(b) => b,
        Err(e) => return mcp_error(&e.to_string()),
    };

    if let Some(save_path) = args
        .get("save_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Err(msg) = validate_safe_write_path(save_path, ctx.protected_dirs) {
            return mcp_error(&msg);
        }
        if let Some(parent) = std::path::Path::new(save_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(save_path, &bytes) {
            return mcp_error(&format!("failed to write {save_path}: {e}"));
        }
        return mcp_ok(&format!(
            "Decrypted & saved {} ({} bytes, {}) to {save_path}",
            att.filename,
            bytes.len(),
            att.content_type
        ));
    }

    if att.content_type.starts_with("image/") {
        return json!({
            "content": [
                { "type": "text", "text": format!("Decrypted {} ({} bytes, {})", att.filename, bytes.len(), att.content_type) },
                { "type": "image", "data": B64.encode(&bytes), "mimeType": att.content_type }
            ],
            "isError": false
        });
    }

    if is_text_mime(&att.content_type, &att.filename) && bytes.len() <= 256 * 1024 {
        if let Ok(text) = String::from_utf8(bytes.clone()) {
            return mcp_ok(&format!(
                "--- {} ({} bytes, {}) ---\n{text}",
                att.filename,
                bytes.len(),
                att.content_type
            ));
        }
    }

    if bytes.len() <= 4 * 1024 * 1024 {
        return mcp_ok(&format!(
            "Decrypted {} ({} bytes, {}). Pass `save_path` to save directly to disk, or decode data_base64:\n{}",
            att.filename,
            bytes.len(),
            att.content_type,
            B64.encode(bytes)
        ));
    }

    mcp_ok(&format!(
        "Decrypted {} ({} bytes, {}) is large; call `get_file` again with `save_path` to write it directly to disk.",
        att.filename,
        bytes.len(),
        att.content_type
    ))
}

pub(crate) async fn tool_upload_image(ctx: &ToolContext<'_>, args: &Value) -> Value {
    if ctx.relay.is_none() {
        return mcp_error("upload_image requires a live relay connection");
    }
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let (channel_owned, task_id) = match resolve_optional_task_attachment(ctx, args, author, "macs")
    {
        Ok(v) => v,
        Err(msg) => return mcp_error(&msg),
    };
    let channel = channel_owned.as_str();

    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "files:share", None)
    {
        return mcp_error(&denied);
    }

    let filename = args
        .get("filename")
        .and_then(Value::as_str)
        .unwrap_or("screenshot.png");
    let content_type = args
        .get("content_type")
        .and_then(Value::as_str)
        .unwrap_or("image/png");
    let caption = args
        .get("caption")
        .and_then(Value::as_str)
        .unwrap_or("Attached screenshot");

    if ctx.engine.is_shared_channel(channel) {
        let findings = scan_outbound_secrets(caption);
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held {filename} for shared channel #{channel}: detected {}. Redact before sharing.",
                findings.join(", ")
            ));
        }
    }

    let raw_bytes = if let Some(b64) = args.get("data_base64").and_then(Value::as_str) {
        match B64.decode(b64.trim()) {
            Ok(bytes) => bytes,
            Err(e) => return mcp_error(&format!("invalid data_base64: {e}")),
        }
    } else if let Some(path) = args.get("file_path").and_then(Value::as_str) {
        match read_regular_file_bounded(path, ctx.protected_dirs) {
            Ok(bytes) => bytes,
            Err(msg) => return mcp_error(&msg),
        }
    } else {
        return mcp_error("provide either data_base64 or file_path");
    };
    if raw_bytes.len() > 50 * 1024 * 1024 {
        return mcp_error("image exceeds 50 MiB encrypted blob limit");
    }

    let mut tags = vec!["image".to_owned()];
    if task_id.is_some() {
        tags.push("task".to_owned());
    }
    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task_id = task_id;
    payload.tags = tags;

    publish_or_local(
        ctx,
        channel,
        payload,
        vec![(filename.to_owned(), content_type.to_owned(), raw_bytes)],
    )
    .await
}

pub(crate) async fn tool_get_image(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(seq_id) = args.get("seq_id").and_then(Value::as_i64) else {
        return mcp_error("seq_id is required");
    };
    let idx = args
        .get("attachment_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);

    let msg = match ctx.engine.store().get_message(seq_id) {
        Ok(Some(m)) => m,
        Ok(None) => return mcp_error(&format!("message #{seq_id} not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if let Some(ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    {
        if !msg.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    match open_file(ctx.kept_files, ctx.engine, ctx.relay, att).await {
        Ok(bytes) => json!({
            "content": [
                { "type": "text", "text": format!("Decrypted {} ({} bytes)", att.filename, bytes.len()) },
                { "type": "image", "data": B64.encode(bytes), "mimeType": att.content_type }
            ],
            "isError": false
        }),
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;

fn normalize_path_for_prefix_check(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw
        .strip_prefix("//?/")
        .or_else(|| raw.strip_prefix("//./"))
        .unwrap_or(&raw);
    stripped.trim_end_matches('/').to_ascii_lowercase()
}

fn path_is_within_protected_dirs(
    path: &std::path::Path,
    protected_dirs: &[std::path::PathBuf],
) -> bool {
    if protected_dirs.is_empty() {
        return false;
    }
    let norm = normalize_path_for_prefix_check(path);
    protected_dirs.iter().any(|dir| {
        let dir_norm = normalize_path_for_prefix_check(dir);
        !dir_norm.is_empty()
            && (norm == dir_norm
                || norm
                    .strip_prefix(&dir_norm)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

fn is_sensitive_path(path: &std::path::Path, protected_dirs: &[std::path::PathBuf]) -> bool {
    if path_is_within_protected_dirs(path, protected_dirs) {
        return true;
    }
    let norm = normalize_path_for_prefix_check(path);
    let blocked_segments = [
        "/.ssh/",
        "/.gnupg/",
        "/.aws/",
        "/.kube/",
        "/.rdio/",
        "/sh.rdio.desktop/",
        "/rdio-desktop/",
        "/library/keychains/",
        "/etc/shadow",
        "/etc/sudoers",
    ];
    if blocked_segments.iter().any(|seg| norm.contains(seg)) {
        return true;
    }
    let blocked_suffixes = [
        "/.ssh",
        "/.gnupg",
        "/.aws",
        "/.kube",
        "/.rdio",
        "/sh.rdio.desktop",
        "/rdio-desktop",
    ];
    blocked_suffixes.iter().any(|suf| norm.ends_with(suf))
}

fn validate_safe_write_path(
    raw: &str,
    protected_dirs: &[std::path::PathBuf],
) -> Result<(), String> {
    if raw.contains('\0') {
        return Err("invalid save_path".to_owned());
    }
    let p = std::path::Path::new(raw);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("refusing save_path containing parent directory traversal (..)".to_owned());
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err("refusing to write through a symbolic link".to_owned());
        }
    }
    if is_sensitive_path(p, protected_dirs) {
        return Err("refusing to write into a protected credential directory".to_owned());
    }
    if let Ok(canon) = std::fs::canonicalize(p) {
        if is_sensitive_path(&canon, protected_dirs) {
            return Err("refusing to write into a protected credential directory".to_owned());
        }
    }
    for ancestor in p.ancestors().skip(1) {
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            if is_sensitive_path(&canon, protected_dirs) {
                return Err("refusing to write into a protected credential directory".to_owned());
            }
            break;
        }
    }
    let lower = normalize_path_for_prefix_check(p);
    let blocked_files = [
        "/.zshrc",
        "/.zprofile",
        "/.bashrc",
        "/.bash_profile",
        "/.profile",
        "/.gitconfig",
        "/.netrc",
    ];
    if blocked_files.iter().any(|f| lower.ends_with(f))
        || lower.starts_with("/etc/")
        || lower.starts_with("/system/")
        || lower.starts_with("/usr/")
    {
        return Err("refusing to overwrite system or shell startup file".to_owned());
    }
    Ok(())
}

pub(crate) fn read_regular_file_bounded(
    raw: &str,
    protected_dirs: &[std::path::PathBuf],
) -> Result<Vec<u8>, String> {
    if raw.contains('\0') {
        return Err("invalid file_path".to_owned());
    }
    let raw_path = std::path::Path::new(raw);
    if is_sensitive_path(raw_path, protected_dirs) {
        return Err("refusing to read from a protected credential directory".to_owned());
    }
    let canon =
        std::fs::canonicalize(raw_path).map_err(|e| format!("failed to resolve file_path: {e}"))?;
    if is_sensitive_path(&canon, protected_dirs) {
        return Err("refusing to read from a protected credential directory".to_owned());
    }
    let meta = std::fs::metadata(&canon).map_err(|e| format!("failed to stat file_path: {e}"))?;
    if !meta.is_file() {
        return Err("file_path must point to a regular file".to_owned());
    }
    if meta.len() > MAX_UPLOAD_BYTES {
        return Err("file exceeds 50 MiB encrypted blob limit".to_owned());
    }
    std::fs::read(&canon).map_err(|e| format!("failed to read file_path: {e}"))
}

fn read_upload_bytes(
    args: &Value,
    protected_dirs: &[std::path::PathBuf],
) -> Result<(Vec<u8>, String), String> {
    if let Some(path) = args
        .get("file_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bytes = read_regular_file_bounded(path, protected_dirs)?;
        let base = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_owned();
        Ok((bytes, base))
    } else if let Some(txt) = args.get("text_content").and_then(Value::as_str) {
        Ok((txt.as_bytes().to_vec(), "document.md".to_owned()))
    } else if let Some(b64) = args.get("data_base64").and_then(Value::as_str) {
        let bytes = B64
            .decode(b64.trim())
            .map_err(|e| format!("invalid data_base64: {e}"))?;
        Ok((bytes, "attachment.bin".to_owned()))
    } else {
        Err("provide one of: file_path, text_content, or data_base64".to_owned())
    }
}

pub(crate) fn infer_mime_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "txt" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "ts" | "tsx" => "text/typescript",
        "rs" => "text/x-rust",
        "py" => "text/x-python",
        "yaml" | "yml" => "text/yaml",
        "toml" => "text/toml",
        "sql" => "text/x-sql",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

pub(crate) fn is_text_mime(content_type: &str, filename: &str) -> bool {
    let ct = content_type.to_lowercase();
    if ct.starts_with("text/")
        || ct == "application/json"
        || ct == "application/xml"
        || ct == "application/javascript"
    {
        return true;
    }
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "md" | "markdown"
            | "txt"
            | "json"
            | "csv"
            | "yaml"
            | "yml"
            | "toml"
            | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "sh"
            | "sql"
            | "log"
            | "html"
            | "css"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_credential_and_shell_paths_are_blocked() {
        let empty: &[std::path::PathBuf] = &[];
        assert!(is_sensitive_path(
            std::path::Path::new("/Users/alice/.ssh/id_ed25519"),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new("/Users/alice/.rdio/vault.json"),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new(
                "/Users/alice/Library/Application Support/sh.rdio.desktop/vault.json"
            ),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new(
                "/Users/alice/Library/Application Support/sh.rdio.desktop/local.db"
            ),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new(r"C:\Users\alice\AppData\Roaming\sh.rdio.desktop\vault.json"),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new(r"C:\Users\alice\AppData\Local\sh.rdio.desktop\owner-key.dpapi"),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new("/repo/apps/desktop/src-tauri/data/rdio-desktop/vault.json"),
            empty
        ));
        assert!(is_sensitive_path(
            std::path::Path::new("/Users/alice/.aws/credentials"),
            empty
        ));
        assert!(!is_sensitive_path(
            std::path::Path::new("/Users/alice/Desktop/screenshot.png"),
            empty
        ));

        assert!(validate_safe_write_path("/Users/alice/.zshrc", empty).is_err());
        assert!(validate_safe_write_path("/Users/alice/.ssh/authorized_keys", empty).is_err());
        assert!(validate_safe_write_path(
            "/Users/alice/Library/Application Support/sh.rdio.desktop/vault.json",
            empty
        )
        .is_err());
        assert!(validate_safe_write_path(
            r"C:\Users\alice\AppData\Roaming\sh.rdio.desktop\local.db",
            empty
        )
        .is_err());
        assert!(validate_safe_write_path("/etc/hosts", empty).is_err());
        assert!(validate_safe_write_path("/tmp/demo\0.png", empty).is_err());
        assert!(validate_safe_write_path("/tmp/rdio-demo.png", empty).is_ok());
    }

    #[test]
    fn custom_protected_data_dir_blocks_both_read_and_write() {
        let dir = std::env::temp_dir().join(format!("rdio-custom-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let vault = dir.join("vault.json");
        std::fs::write(&vault, b"{\"secret\":true}").unwrap();
        let canon = std::fs::canonicalize(&dir).unwrap();
        let protected = vec![dir.clone(), canon];

        assert!(read_regular_file_bounded(&vault.to_string_lossy(), &protected).is_err());
        assert!(validate_safe_write_path(&vault.to_string_lossy(), &protected).is_err());
        assert!(validate_safe_write_path(
            &dir.join("nested")
                .join("new-sub")
                .join("local.db")
                .to_string_lossy(),
            &protected
        )
        .is_err());

        // Bypass #1: `..` traversal through a missing sibling directory into the protected folder.
        let base = dir.parent().unwrap();
        let dir_name = dir.file_name().unwrap().to_string_lossy();
        let traversal = base
            .join("missing-sibling")
            .join("..")
            .join(dir_name.as_ref())
            .join("vault.json");
        assert!(validate_safe_write_path(&traversal.to_string_lossy(), &protected).is_err());

        // Bypass #2: symlink (live or dangling) as the final path component pointing into protected dir.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_dir =
                std::env::temp_dir().join(format!("rdio-link-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&link_dir);
            std::fs::create_dir_all(&link_dir).unwrap();

            let live_link = link_dir.join("link.png");
            symlink(&vault, &live_link).unwrap();
            assert!(validate_safe_write_path(&live_link.to_string_lossy(), &protected).is_err());

            let dangling_link = link_dir.join("dangling.png");
            symlink(dir.join("not-yet-created.db"), &dangling_link).unwrap();
            assert!(
                validate_safe_write_path(&dangling_link.to_string_lossy(), &protected).is_err()
            );

            let _ = std::fs::remove_dir_all(&link_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn task_attachment_resolution_enforces_channel_isolation_and_existence() {
        use crate::{LocalStore, RdioEngine};
        use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
        use tokio::sync::broadcast;

        let db = std::env::temp_dir().join(format!(
            "rdio-file-task-res-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-file-task",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let (local_tx, _) = broadcast::channel(16);
        let (incoming_tx, _) = broadcast::channel(16);
        let ctx = ToolContext {
            engine: &engine,
            relay: None,
            host_label: "mbp",
            local_tx: &local_tx,
            incoming_tx: &incoming_tx,
            authenticated_principal: None,
            protected_dirs: &[],
            kept_files: None,
        };

        let created = crate::mcp::tasks::tool_upsert_task(
            &ctx,
            &json!({
                "author": "codex",
                "channel": "rdio.sh",
                "task_id": "task_design_1",
                "title": "Mac onboarding screens"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);

        // Omitting channel defaults cleanly to the task's channel.
        let (ch, tid) = resolve_optional_task_attachment(
            &ctx,
            &json!({ "task_id": "task_design_1" }),
            "codex",
            "homebase",
        )
        .unwrap();
        assert_eq!(ch, "rdio.sh");
        assert_eq!(tid.as_deref(), Some("task_design_1"));

        // Mismatched channel is denied.
        let cross = resolve_optional_task_attachment(
            &ctx,
            &json!({ "channel": "other-chan", "task_id": "task_design_1" }),
            "codex",
            "homebase",
        );
        assert!(cross.is_err());

        // Unknown task_id is rejected instead of silently detaching.
        let missing = resolve_optional_task_attachment(
            &ctx,
            &json!({ "channel": "rdio.sh", "task_id": "task_missing_999" }),
            "codex",
            "homebase",
        );
        assert!(missing.is_err());

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn file_audience_reports_channel_scope_and_device_wrapped_transfer_isolates_bystander() {
        use crate::{LocalStore, RdioEngine};
        use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
        let db = std::env::temp_dir().join(format!(
            "rdio-p4-audience-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let sender = DeviceIdentity::generate();
        let target = DeviceIdentity::generate();
        let bystander = DeviceIdentity::generate();
        let engine = RdioEngine::new(
            "ws-p4-files",
            0,
            sender,
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "MacBook Pro",
        )
        .unwrap();
        engine
            .trust_peer(&target.public_identity(), "Mac mini")
            .unwrap();
        engine
            .trust_peer(&bystander.public_identity(), "Guest Laptop")
            .unwrap();

        // 1. Channel upload with @mention in caption explicitly warns about full 3-peer channel scope.
        let ch_scope =
            describe_file_audience(&engine, "rdio.sh", "@agy-ci here is the dummy file", None);
        assert!(
            ch_scope.contains("channel #rdio.sh (3 peers:"),
            "got: {ch_scope}"
        );
        assert!(
            ch_scope.contains("does NOT restrict"),
            "must warn about @mention on multi-peer channel, got: {ch_scope}"
        );

        // 2. Device-only X25519 transfer explicitly states device-only scope AND isolates Bystander.
        let dev_scope = describe_file_audience(
            &engine,
            "rdio.sh",
            "signing request",
            Some((&target.public_identity(), "Mac mini")),
        );
        assert!(
            dev_scope.contains("device-only (Mac mini"),
            "got: {dev_scope}"
        );

        let payload_bytes = b"harmless-dummy-secret-kit";
        let (ct, desc) =
            rdio_crypto::encrypt_attachment("ws-p4-files", "aad-1", payload_bytes).unwrap();
        let wrapped = rdio_crypto::wrap_attachment_key_for_device(
            "ws-p4-files",
            "aad-1",
            &desc.key_b64,
            &target.public_identity(),
        )
        .unwrap();
        let att_ref = rdio_protocol::PlaintextAttachmentRef {
            blob_id: "blob-1:aad-1".to_owned(),
            filename: "kit.txt".to_owned(),
            content_type: "text/plain".to_owned(),
            size_bytes: desc.size_bytes,
            key_b64: wrapped.wrapped_key_b64,
            nonce_b64: desc.nonce_b64,
            ciphertext_sha256_hex: desc.ciphertext_sha256_hex,
            recipient_wrap: Some(Box::new(rdio_protocol::DeviceWrappedKey {
                recipient_device_id: wrapped.recipient_device_id,
                ephemeral_x25519_b64: wrapped.ephemeral_x25519_b64,
                nonce_b64: wrapped.nonce_b64,
            })),
        };

        // Target decrypts cleanly; Bystander fails closed!
        let opened =
            crate::sync::open_attachment_for_device("ws-p4-files", &att_ref, &ct, Some(&target))
                .unwrap();
        assert_eq!(opened, payload_bytes);
        assert!(crate::sync::open_attachment_for_device(
            "ws-p4-files",
            &att_ref,
            &ct,
            Some(&bystander),
        )
        .is_err());

        let _ = std::fs::remove_file(db);
    }
}
