//! Collaborative E2EE Pages MCP tools (`list_pages`, `get_page`, `upsert_page`,
//! `edit_page_block`, `set_page_cursor`, `delete_page`).

use rdio_protocol::{
    MessageKind, PageBlockEdit, PageBlockOp, PagePresence, PageRecord, PlaintextMessagePayload,
};
use serde_json::Value;

use crate::policy::scan_outbound_secrets;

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

/// Splits a Markdown body into logical top-level blocks without splitting inside fenced code blocks.
fn split_markdown_blocks(md: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut in_fence = false;

    for line in md.replace("\r\n", "\n").lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            current.push(line.to_owned());
            continue;
        }
        if !in_fence && trimmed.is_empty() {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
            continue;
        }
        current.push(line.to_owned());
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }
    blocks
}

fn apply_block_op(
    page: &mut PageRecord,
    op: PageBlockOp,
    block_index: Option<u32>,
    markdown: &str,
) -> Result<u32, &'static str> {
    let mut blocks = split_markdown_blocks(&page.body_md);
    let target_body_idx = block_index
        .and_then(|b| b.checked_sub(1))
        .map(|b| b as usize);
    let edited_cursor_block: u32 = match op {
        PageBlockOp::Append => {
            blocks.push(markdown.to_owned());
            u32::try_from(blocks.len()).unwrap_or(1)
        }
        PageBlockOp::InsertAfter => {
            let pos = target_body_idx.map_or(blocks.len(), |i| (i + 1).min(blocks.len()));
            blocks.insert(pos, markdown.to_owned());
            u32::try_from(pos + 1).unwrap_or(1)
        }
        PageBlockOp::Replace => {
            if block_index == Some(0) {
                markdown
                    .trim_start_matches('#')
                    .trim()
                    .clone_into(&mut page.title);
                0
            } else if let Some(idx) = target_body_idx.filter(|&i| i < blocks.len()) {
                markdown.clone_into(&mut blocks[idx]);
                u32::try_from(idx + 1).unwrap_or(1)
            } else {
                blocks.push(markdown.to_owned());
                u32::try_from(blocks.len()).unwrap_or(1)
            }
        }
        PageBlockOp::Delete => {
            if let Some(idx) = target_body_idx.filter(|&i| i < blocks.len()) {
                blocks.remove(idx);
                u32::try_from(idx.max(1)).unwrap_or(1)
            } else {
                return Err("valid 1-based block_index is required for delete");
            }
        }
    };
    page.body_md = blocks.join("\n\n");
    page.yjs_update_b64 = None;
    Ok(edited_cursor_block)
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

    let page_id = args
        .get("page_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("page_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            ToOwned::to_owned,
        );
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }
    let existing = ctx.engine.store().get_page(&page_id).ok().flatten();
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
        title: title.to_owned(),
        body_md: body_md.to_owned(),
        yjs_update_b64,
        updated_by: author.to_owned(),
        tags: tags.clone(),
        updated_at: chrono::Utc::now(),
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
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('#'))
        .filter(|s| !s.is_empty())
        .unwrap_or(&page.channel_id)
        .to_owned();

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
    page.updated_at = chrono::Utc::now();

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

    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('#'))
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            ctx.engine
                .store()
                .get_page(page_id)
                .ok()
                .flatten()
                .map(|p| p.channel_id)
        })
        .unwrap_or_else(|| "homebase".to_owned());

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
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "pages:write", None)
    {
        return mcp_error(&denied);
    }

    let tombstone = PageRecord {
        page_id: page_id.to_owned(),
        channel_id: channel.to_owned(),
        title: String::new(),
        body_md: String::new(),
        yjs_update_b64: None,
        updated_by: author.to_owned(),
        tags: Vec::new(),
        updated_at: chrono::Utc::now(),
        deleted: true,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("deleted page [{page_id}]"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.page = Some(tombstone);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}
