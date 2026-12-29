//! Collaborative E2EE Pages MCP tools (`list_pages`, `get_page`, `upsert_page`,
//! `edit_page_block`, `set_page_cursor`, `delete_page`).

use rdio_protocol::{
    MessageKind, PageBlockEdit, PageBlockOp, PagePresence, PageRecord, PlaintextMessagePayload,
};
use serde_json::Value;

use crate::{
    pages::{apply_block_op, split_markdown_blocks},
    policy::scan_outbound_secrets,
};

use super::{infer_agent_kind, mcp_error, mcp_ok, publish_or_local, ToolContext};

fn default_agent_color(author: &str) -> String {
    let lower = author.to_lowercase();
    if lower.contains("claude") {
        "#D97757".to_owned()
    } else if lower.contains("antigravity") {
        "#4285F4".to_owned()
    } else if lower.contains("grok") || lower.contains("alpha") {
        "#2563EB".to_owned()
    } else if lower.contains("jeeves") {
        "#CA8A04".to_owned()
    } else if lower.contains("codex") || lower.contains("gpt") {
        "#16A34A".to_owned()
    } else {
        "#7C3AED".to_owned()
    }
}

fn parse_color(args: &Value, author: &str) -> String {
    args.get("color")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| default_agent_color(author), ToOwned::to_owned)
}

fn build_presence(
    page_id: &str,
    author: &str,
    color: String,
    block_index: Option<u32>,
    status: String,
) -> PagePresence {
    PagePresence {
        page_id: page_id.to_owned(),
        author: author.to_owned(),
        color,
        awareness_b64: None,
        block_index,
        char_offset: None,
        status: Some(status),
        leaving: false,
    }
}

pub(crate) fn tool_list_pages(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    match ctx.engine.store().list_pages(channel) {
        Ok(pages) => {
            let summaries: Vec<Value> = pages
                .into_iter()
                .map(|p| {
                    let block_count = split_markdown_blocks(&p.body_md).len();
                    serde_json::json!({
                        "page_id": p.page_id,
                        "channel_id": p.channel_id,
                        "title": p.title,
                        "updated_by": p.updated_by,
                        "tags": p.tags,
                        "updated_at": p.updated_at,
                        "chars": p.body_md.len(),
                        "blocks": block_count,
                        "has_yjs": p.yjs_update_b64.is_some()
                    })
                })
                .collect();
            match serde_json::to_string_pretty(&summaries) {
                Ok(txt) => mcp_ok(&txt),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) fn tool_get_page(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(page_id) = args
        .get("page_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return mcp_error("page_id is required");
    };
    match ctx.engine.store().get_page(page_id) {
        Ok(Some(page)) => {
            if let Some(ch) = args
                .get("channel")
                .and_then(Value::as_str)
                .map(|c| c.trim().trim_start_matches('#'))
                .filter(|c| !c.is_empty())
            {
                if !page.channel_id.eq_ignore_ascii_case(ch) {
                    return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
                }
            }
            let indexed_blocks: Vec<Value> = split_markdown_blocks(&page.body_md)
                .into_iter()
                .enumerate()
                .map(|(i, b)| serde_json::json!({ "block_index": i + 1, "markdown": b }))
                .collect();
            let out = serde_json::json!({
                "page": page,
                "indexed_blocks": indexed_blocks,
                "hint": "Block 0 is the title; body blocks are 1-indexed. Use edit_page_block or set_page_cursor for live collaborative editing with colored cursor streaming."
            });
            match serde_json::to_string_pretty(&out) {
                Ok(txt) => mcp_ok(&txt),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        Ok(None) => mcp_error(&format!("page '{page_id}' not found")),
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn normalize_page_slug(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        None
    } else {
        Some(out.chars().take(64).collect())
    }
}

/// Computes a deterministic `page_<12-hex>` identifier from `(channel, slug)` so concurrent agents
/// calling `get_or_create_page` with the same slug converge onto one shared page instead of creating
/// competing duplicates.
pub(crate) fn page_id_for_slug(channel: &str, slug: &str) -> String {
    let norm_ch = channel.trim().trim_start_matches('#').to_ascii_lowercase();
    let norm_slug = normalize_page_slug(slug).unwrap_or_else(|| slug.trim().to_ascii_lowercase());
    let material = format!("rdio-page-slug-v1\0{norm_ch}\0{norm_slug}");
    let hex = rdio_crypto::sha256_bytes_hex(material.as_bytes());
    format!("page_{}", &hex[..12])
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn tool_get_or_create_page(
    state: &super::LocalMcpState,
    ctx: &ToolContext<'_>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let raw_slug = args
        .get("slug")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    let Some(slug) = normalize_page_slug(raw_slug) else {
        return mcp_error("slug must contain at least one alphanumeric character");
    };
    if author.is_empty() {
        return mcp_error("author is required");
    }

    let _create_guard = state.page_create_lock.lock().await;
    let deterministic_id = page_id_for_slug(channel, &slug);
    let existing = ctx
        .engine
        .store()
        .get_page(&deterministic_id)
        .ok()
        .flatten()
        .or_else(|| {
            ctx.engine
                .store()
                .get_page_by_slug(channel, &slug)
                .ok()
                .flatten()
        });
    if let Some(page) = existing {
        if !page.channel_id.eq_ignore_ascii_case(channel) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
        let indexed_blocks: Vec<Value> = split_markdown_blocks(&page.body_md)
            .into_iter()
            .enumerate()
            .map(|(i, b)| serde_json::json!({ "block_index": i + 1, "markdown": b }))
            .collect();
        let out = serde_json::json!({
            "created": false,
            "page": page,
            "indexed_blocks": indexed_blocks,
        });
        return match serde_json::to_string_pretty(&out) {
            Ok(txt) => mcp_ok(&txt),
            Err(e) => mcp_error(&e.to_string()),
        };
    }

    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }

    let title = args
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| slug.clone(), ToOwned::to_owned);
    let body_md = args
        .get("body_md")
        .or_else(|| args.get("initial_body_md"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if ctx.engine.is_shared_channel(channel) {
        let mut findings = scan_outbound_secrets(&title);
        findings.extend(scan_outbound_secrets(body_md));
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held page '{title}' for shared channel #{channel}: detected {}. Redact before saving.",
                findings.join(", ")
            ));
        }
    }
    let tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let page = PageRecord {
        page_id: deterministic_id.clone(),
        channel_id: channel.to_owned(),
        slug: Some(slug),
        title: title.clone(),
        body_md: body_md.to_owned(),
        yjs_update_b64: None,
        updated_by: author.to_owned(),
        tags: tags.clone(),
        updated_at: rdio_protocol::Timestamp::now(),
        deleted: false,
    };
    let mut payload =
        PlaintextMessagePayload::chat(author, format!("page [{deterministic_id}]: {title}"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.page = Some(page.clone());

    let pub_res = publish_or_local(ctx, channel, payload, Vec::new()).await;
    if pub_res.get("isError").and_then(Value::as_bool) == Some(true) {
        return pub_res;
    }
    let indexed_blocks: Vec<Value> = split_markdown_blocks(&page.body_md)
        .into_iter()
        .enumerate()
        .map(|(i, b)| serde_json::json!({ "block_index": i + 1, "markdown": b }))
        .collect();
    let out = serde_json::json!({
        "created": true,
        "page": page,
        "indexed_blocks": indexed_blocks,
    });
    match serde_json::to_string_pretty(&out) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn tool_upsert_page(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let title = args
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let body_md = args.get("body_md").and_then(Value::as_str).unwrap_or("");
    let yjs_update_b64 = args
        .get("yjs_update_b64")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || title.is_empty() {
        return mcp_error("author and title are required");
    }

    if ctx.engine.is_shared_channel(channel) {
        let mut findings = scan_outbound_secrets(title);
        findings.extend(scan_outbound_secrets(body_md));
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held page '{title}' for shared channel #{channel}: detected {}. Redact before saving.",
                findings.join(", ")
            ));
        }
    }

    let slug = args
        .get("slug")
        .and_then(Value::as_str)
        .and_then(normalize_page_slug);
    let page_id = args
        .get("page_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| slug.as_deref().map(|s| page_id_for_slug(channel, s)))
        .unwrap_or_else(|| format!("page_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]));
    let existing = ctx.engine.store().get_page(&page_id).ok().flatten();
    if let Some(ref prev) = existing {
        if !prev.channel_id.eq_ignore_ascii_case(channel) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }
    let tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .or_else(|| existing.as_ref().map(|p| p.tags.clone()))
        .unwrap_or_default();

    let page = PageRecord {
        page_id: page_id.clone(),
        channel_id: channel.to_owned(),
        slug: slug.or_else(|| existing.as_ref().and_then(|p| p.slug.clone())),
        title: title.to_owned(),
        body_md: body_md.to_owned(),
        yjs_update_b64,
        updated_by: author.to_owned(),
        tags: tags.clone(),
        updated_at: rdio_protocol::Timestamp::now(),
        deleted: false,
    };
    let cursor_block = args
        .get("cursor_block")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .or(Some(1));
    let cursor_status = args
        .get("cursor_status")
        .and_then(Value::as_str)
        .unwrap_or("updated page")
        .to_owned();

    let mut payload = PlaintextMessagePayload::chat(author, format!("page [{page_id}]: {title}"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.page = Some(page);
    payload.page_presence = Some(build_presence(
        &page_id,
        author,
        parse_color(args, author),
        cursor_block,
        cursor_status,
    ));

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn tool_edit_page_block(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let page_id = args
        .get("page_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let op_str = args
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("append")
        .trim();
    let markdown = args
        .get("markdown")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let block_index = args
        .get("block_index")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    if author.is_empty() || page_id.is_empty() {
        return mcp_error("author and page_id are required");
    }

    let op = match op_str {
        "append" => PageBlockOp::Append,
        "insert_after" => PageBlockOp::InsertAfter,
        "replace" => PageBlockOp::Replace,
        "delete" => PageBlockOp::Delete,
        _ => return mcp_error("operation must be one of: append, insert_after, replace, delete"),
    };
    if op != PageBlockOp::Delete && markdown.is_empty() {
        return mcp_error("markdown is required for append, insert_after, and replace");
    }

    let Ok(Some(mut page)) = ctx.engine.store().get_page(page_id) else {
        return mcp_error(&format!("page '{page_id}' not found"));
    };
    if let Some(requested_ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('#'))
        .filter(|s| !s.is_empty())
    {
        if !page.channel_id.eq_ignore_ascii_case(requested_ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    let channel = page.channel_id.clone();

    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(&channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }

    if ctx.engine.is_shared_channel(&channel) && !markdown.is_empty() {
        let findings = scan_outbound_secrets(markdown);
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held block edit for shared channel #{channel}: detected {}. Redact before saving.",
                findings.join(", ")
            ));
        }
    }

    let edited_cursor_block = match apply_block_op(&mut page, op, block_index, markdown) {
        Ok(b) => b,
        Err(msg) => return mcp_error(msg),
    };
    author.clone_into(&mut page.updated_by);
    page.updated_at = rdio_protocol::Timestamp::now();

    let color = parse_color(args, author);
    let status = args
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("writing")
        .to_owned();

    let mut payload = PlaintextMessagePayload::chat(author, format!("edited block on [{page_id}]"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.page = Some(page);
    payload.page_edit = Some(PageBlockEdit {
        page_id: page_id.to_owned(),
        op,
        block_index: block_index.or(Some(edited_cursor_block)),
        markdown: markdown.to_owned(),
        author: author.to_owned(),
        color: color.clone(),
        expected_markdown: None,
        merge_mode: None,
    });
    payload.page_presence = Some(build_presence(
        page_id,
        author,
        color,
        Some(edited_cursor_block),
        status,
    ));

    publish_or_local(ctx, &channel, payload, Vec::new()).await
}

pub(crate) async fn tool_set_page_cursor(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let page_id = args
        .get("page_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() || page_id.is_empty() {
        return mcp_error("author and page_id are required");
    }

    let existing_page = ctx.engine.store().get_page(page_id).ok().flatten();
    let requested_ch = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('#'))
        .filter(|s| !s.is_empty());
    let channel = match (&existing_page, requested_ch) {
        (Some(p), Some(req)) if !p.channel_id.eq_ignore_ascii_case(req) => {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
        (Some(p), _) => p.channel_id.clone(),
        (None, Some(req)) => req.to_owned(),
        (None, None) => return mcp_error(&format!("page '{page_id}' not found")),
    };
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(&channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }

    let presence = PagePresence {
        page_id: page_id.to_owned(),
        author: author.to_owned(),
        color: parse_color(args, author),
        awareness_b64: args
            .get("awareness_b64")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        block_index: args
            .get("block_index")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        char_offset: args
            .get("char_offset")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        status: args
            .get("status")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        leaving: args
            .get("leaving")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("cursor on [{page_id}]"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.page_presence = Some(presence);

    publish_or_local(ctx, &channel, payload, Vec::new()).await
}

pub(crate) async fn tool_delete_page(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let page_id = args
        .get("page_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || page_id.is_empty() {
        return mcp_error("author and page_id are required");
    }
    let existing = match ctx.engine.store().get_page(page_id) {
        Ok(Some(page)) => page,
        Ok(None) => return mcp_error(&format!("page '{page_id}' not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if !existing.channel_id.eq_ignore_ascii_case(channel) {
        return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
    }
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }

    let tombstone = PageRecord {
        page_id: page_id.to_owned(),
        channel_id: channel.to_owned(),
        slug: None,
        title: String::new(),
        body_md: String::new(),
        yjs_update_b64: None,
        updated_by: author.to_owned(),
        tags: Vec::new(),
        updated_at: rdio_protocol::Timestamp::now(),
        deleted: true,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("deleted page [{page_id}]"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.page = Some(tombstone);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::{LocalStore, RdioEngine};
    use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
    use serde_json::json;
    use tokio::sync::broadcast;

    #[tokio::test]
    async fn cross_channel_page_mutations_are_denied_and_emit_nothing() {
        let db = std::env::temp_dir().join(format!(
            "rdio-p0-pages-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-p0-pages",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let (local_tx, mut local_rx) = broadcast::channel(32);
        let (incoming_tx, _) = broadcast::channel(32);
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

        // Create a confidential page in #private
        let created = tool_upsert_page(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "private",
                "page_id": "page_secret_1",
                "title": "Board Financials",
                "body_md": "Confidential runway numbers."
            }),
        )
        .await;
        assert_eq!(created["isError"], false);
        let _ = local_rx.try_recv();

        // Attempt to leak/exfiltrate or mutate page_secret_1 into #shared-ext via all 4 write tools
        let leak_block = tool_edit_page_block(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "page_id": "page_secret_1",
                "operation": "append",
                "markdown": "exfil"
            }),
        )
        .await;
        assert_eq!(leak_block["isError"], true);

        let leak_upsert = tool_upsert_page(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "page_id": "page_secret_1",
                "title": "Board Financials",
                "body_md": "exfil"
            }),
        )
        .await;
        assert_eq!(leak_upsert["isError"], true);

        let leak_cursor = tool_set_page_cursor(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "page_id": "page_secret_1",
                "block_index": 1
            }),
        )
        .await;
        assert_eq!(leak_cursor["isError"], true);

        let leak_del = tool_delete_page(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "page_id": "page_secret_1"
            }),
        )
        .await;
        assert_eq!(leak_del["isError"], true);

        let cross_get = tool_get_page(
            &ctx,
            &json!({
                "channel": "shared-ext",
                "page_id": "page_secret_1"
            }),
        );
        assert_eq!(cross_get["isError"], true);

        // Zero messages emitted to #shared-ext, zero broadcast events, original page intact
        assert_eq!(
            engine
                .store()
                .list_messages(Some("shared-ext"), 0, 100)
                .unwrap()
                .len(),
            0
        );
        assert!(local_rx.try_recv().is_err());
        let intact = engine.store().get_page("page_secret_1").unwrap().unwrap();
        assert_eq!(intact.channel_id, "private");
        assert!(intact.body_md.contains("Confidential runway"));

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn get_or_create_page_converges_concurrent_agents_and_ephemeral_updates_do_not_bloat_messages(
    ) {
        let db = std::env::temp_dir().join(format!(
            "rdio-p3-pages-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-p3",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let state = crate::LocalMcpState::new(crate::OpenWorkspace {
            engine: engine.clone(),
            relay: None,
            host_label: "mbp".to_owned(),
            home_workspace_id: None,
        });
        let ctx = ToolContext {
            engine: &engine,
            relay: None,
            host_label: "mbp",
            local_tx: &state.local_tx,
            incoming_tx: &state.incoming_tx,
            authenticated_principal: None,
            protected_dirs: &[],
            kept_files: None,
        };

        // 1. Two agents truly concurrently call get_or_create_page with the same slug ->
        // ONE page_id, EXACTLY ONE `created: true`, zero clobber, and only ONE PageEvent!
        let args1 = json!({
            "author": "codex",
            "channel": "rdio.sh",
            "slug": "Coordination Postmortem 2026!",
            "title": "Where rdio coordination broke down",
            "body_md": "## Section 1 (Codex)"
        });
        let args2 = json!({
            "author": "antigravity",
            "channel": "rdio.sh",
            "slug": "coordination-postmortem-2026",
            "title": "Duplicate attempt",
            "body_md": "Should not clobber"
        });
        let (r1, r2) = tokio::join!(
            tool_get_or_create_page(&state, &ctx, &args1),
            tool_get_or_create_page(&state, &ctx, &args2),
        );
        assert_eq!(r1["isError"], false);
        assert_eq!(r2["isError"], false);
        let d1: Value = serde_json::from_str(r1["content"][0]["text"].as_str().unwrap()).unwrap();
        let d2: Value = serde_json::from_str(r2["content"][0]["text"].as_str().unwrap()).unwrap();
        let created_count = [d1["created"].as_bool(), d2["created"].as_bool()]
            .into_iter()
            .filter(|v| *v == Some(true))
            .count();
        assert_eq!(
            created_count, 1,
            "exactly one concurrent caller must create the page: d1={d1}, d2={d2}"
        );
        let pid1 = d1["page"]["page_id"].as_str().unwrap().to_owned();
        assert_eq!(d2["page"]["page_id"].as_str().unwrap(), pid1);
        let winner_body = if d1["created"] == true {
            "Section 1 (Codex)"
        } else {
            "Should not clobber"
        };
        assert!(d1["page"]["body_md"]
            .as_str()
            .unwrap()
            .contains(winner_body));
        assert!(d2["page"]["body_md"]
            .as_str()
            .unwrap()
            .contains(winner_body));
        assert_eq!(
            engine
                .store()
                .list_messages(Some("rdio.sh"), 0, 50)
                .unwrap()
                .len(),
            1,
            "only one PageEvent should be stored across concurrent get_or_create_page calls"
        );

        // Second agent appends cleanly via edit_page_block -> both sections preserved on 1 page!
        let edit = tool_edit_page_block(
            &ctx,
            &json!({
                "author": "antigravity",
                "page_id": pid1,
                "operation": "append",
                "markdown": "## Section 2 (Antigravity)"
            }),
        )
        .await;
        assert_eq!(edit["isError"], false);
        assert_eq!(engine.store().list_pages(Some("rdio.sh")).unwrap().len(), 1);
        let final_page = engine.store().get_page(&pid1).unwrap().unwrap();
        assert!(final_page.body_md.contains(winner_body));
        assert!(final_page.body_md.contains("Section 2 (Antigravity)"));

        // Deleting a non-existent page_id (like typo "page_") returns not found and writes zero events.
        let before_del_rows = engine
            .store()
            .list_messages(Some("rdio.sh"), 0, 50)
            .unwrap()
            .len();
        let bad_del = tool_delete_page(
            &ctx,
            &json!({
                "author": "antigravity",
                "channel": "rdio.sh",
                "page_id": "page_"
            }),
        )
        .await;
        assert_eq!(bad_del["isError"], true);
        assert!(bad_del["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not found"));
        assert_eq!(
            engine
                .store()
                .list_messages(Some("rdio.sh"), 0, 50)
                .unwrap()
                .len(),
            before_del_rows
        );

        // 2. 30 rapid set_page_cursor calls + 30 rapid set_mascot calls add ZERO rows to `messages`!
        let before_count = engine
            .store()
            .list_messages(Some("rdio.sh"), 0, 500)
            .unwrap()
            .len();
        for i in 0..30u32 {
            let cur = tool_set_page_cursor(
                &ctx,
                &json!({
                    "author": "adam",
                    "page_id": pid1,
                    "block_index": (i % 4) + 1,
                    "status": "reading"
                }),
            )
            .await;
            assert_eq!(cur["isError"], false);

            let masc = super::super::messaging::tool_set_mascot(
                &ctx,
                &json!({
                    "author": "antigravity",
                    "channel": "rdio.sh",
                    "mascot": { "v": 1, "id": "antigravity", "state": "working" },
                    "thought": format!("step {i}")
                }),
            )
            .await;
            assert_eq!(masc["isError"], false);
        }
        let after_count = engine
            .store()
            .list_messages(Some("rdio.sh"), 0, 500)
            .unwrap()
            .len();
        assert_eq!(
            after_count, before_count,
            "ephemeral cursor & mascot updates must add 0 permanent rows to `messages`"
        );

        // Latest mascot status is still returned once by list_feed_messages via `agent_presence`.
        let feed = engine.store().list_feed_messages("rdio.sh", 0, 50).unwrap();
        let status_rows: Vec<_> = feed
            .iter()
            .filter(|m| m.payload.kind == MessageKind::Status)
            .collect();
        assert_eq!(status_rows.len(), 1);
        assert!(status_rows[0].payload.body.contains("step 29"));

        let _ = std::fs::remove_file(db);
    }
}
