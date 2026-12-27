//! E2EE file & image attachment MCP tools (`upload_file`, `get_file`, `upload_image`, `get_image`).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_protocol::PlaintextMessagePayload;
use serde_json::{json, Value};

use crate::policy::scan_outbound_secrets;

use super::{infer_agent_kind, mcp_error, mcp_ok, publish_or_local, ToolContext};

pub(crate) async fn tool_upload_file(ctx: &ToolContext<'_>, args: &Value) -> Value {
    if ctx.relay.is_none() {
        return mcp_error("upload_file requires a live relay connection");
    }
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');

    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "files:share", None)
    {
        return mcp_error(&denied);
    }

    let (raw_bytes, derived_name) = match read_upload_bytes(args) {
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
        if is_text_mime(&content_type, &filename) {
            if let Ok(text) = std::str::from_utf8(&raw_bytes) {
                findings.extend(scan_outbound_secrets(text));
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

    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;

    publish_or_local(
        ctx,
        channel,
        payload,
        vec![(filename, content_type, raw_bytes)],
    )
    .await
}

pub(crate) async fn tool_get_file(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(client) = ctx.relay else {
        return mcp_error("get_file requires a live relay connection");
    };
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
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    let bytes = match client
        .download_and_decrypt_attachment(ctx.engine.workspace_id(), att)
        .await
    {
        Ok(b) => b,
        Err(e) => return mcp_error(&e.to_string()),
    };

    if let Some(save_path) = args
        .get("save_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("macs")
        .trim_start_matches('#');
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

    let raw_bytes = if let Some(b64) = args.get("data_base64").and_then(Value::as_str) {
        match B64.decode(b64.trim()) {
            Ok(bytes) => bytes,
            Err(e) => return mcp_error(&format!("invalid data_base64: {e}")),
        }
    } else if let Some(path) = args.get("file_path").and_then(Value::as_str) {
        match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => return mcp_error(&format!("failed to read file_path: {e}")),
        }
    } else {
        return mcp_error("provide either data_base64 or file_path");
    };

    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = vec!["image".to_owned()];

    publish_or_local(
        ctx,
        channel,
        payload,
        vec![(filename.to_owned(), content_type.to_owned(), raw_bytes)],
    )
    .await
}

pub(crate) async fn tool_get_image(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(client) = ctx.relay else {
        return mcp_error("get_image requires a live relay connection");
    };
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
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    match client
        .download_and_decrypt_attachment(ctx.engine.workspace_id(), att)
        .await
    {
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

fn read_upload_bytes(args: &Value) -> Result<(Vec<u8>, String), String> {
    if let Some(path) = args
        .get("file_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bytes = std::fs::read(path).map_err(|e| format!("failed to read file_path: {e}"))?;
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

fn infer_mime_type(filename: &str) -> &'static str {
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

fn is_text_mime(content_type: &str, filename: &str) -> bool {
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
