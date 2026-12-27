//! Collaborative E2EE Markdown Pages MCP tools (`list_pages`, `get_page`, `upsert_page`, `delete_page`).

use rdio_protocol::{MessageKind, PageRecord, PlaintextMessagePayload};
use serde_json::Value;

use crate::policy::scan_outbound_secrets;

use super::{infer_agent_kind, mcp_error, mcp_ok, publish_or_local, ToolContext};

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
                    serde_json::json!({
                        "page_id": p.page_id,
                        "channel_id": p.channel_id,
                        "title": p.title,
                        "updated_by": p.updated_by,
                        "tags": p.tags,
                        "updated_at": p.updated_at,
                        "chars": p.body_md.len()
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
        Ok(Some(page)) => match serde_json::to_string_pretty(&page) {
            Ok(txt) => mcp_ok(&txt),
            Err(e) => mcp_error(&e.to_string()),
        },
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
            || {
                let raw = uuid::Uuid::new_v4().simple().to_string();
                format!("page_{}", &raw[..12])
            },
            ToOwned::to_owned,
        );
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
        yjs_update_b64: None,
        updated_by: author.to_owned(),
        tags: tags.clone(),
        updated_at: chrono::Utc::now(),
        deleted: false,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("page [{page_id}]: {title}"));
    payload.kind = MessageKind::PageEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.page = Some(page);

    publish_or_local(ctx, channel, payload, Vec::new()).await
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
