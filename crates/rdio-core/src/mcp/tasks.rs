//! Kanban task management MCP tools (`list_tasks`, `upsert_task`, `delete_task`).

use rdio_protocol::{MessageKind, PlaintextMessagePayload, TaskRecord, TaskStatus};
use serde_json::{json, Value};

use crate::policy::scan_outbound_secrets;

use super::{infer_agent_kind, mcp_error, mcp_ok, publish_or_local, ToolContext};

pub(crate) fn tool_get_task(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let Some(task_id) = args
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return mcp_error("task_id is required");
    };
    let task = match ctx.engine.store().get_task(task_id) {
        Ok(Some(t)) => t,
        Ok(None) => return mcp_error(&format!("task '{task_id}' not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    let comments = ctx
        .engine
        .store()
        .list_task_comments(task_id)
        .unwrap_or_default();
    let doc = json!({ "task": task, "comments": comments });
    match serde_json::to_string_pretty(&doc) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) async fn tool_comment_task(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let body = args
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() || task_id.is_empty() || body.is_empty() {
        return mcp_error("author, task_id, and body are required");
    }

    let existing = ctx.engine.store().get_task(task_id).ok().flatten();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
        .or_else(|| existing.as_ref().map(|t| t.channel_id.as_str()))
        .unwrap_or("homebase");

    if let Err(denied) = ctx.engine.enforce_agent_capability(
        channel,
        author,
        "tasks:own_or_write",
        existing.as_ref().and_then(|t| t.assignee.as_deref()),
    ) {
        return mcp_error(&denied);
    }

    if ctx.engine.is_shared_channel(channel) {
        let findings = scan_outbound_secrets(body);
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held task comment in #{channel}: detected {}. Redact before posting.",
                findings.join(", ")
            ));
        }
    }

    let mut payload = PlaintextMessagePayload::chat(author, body);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task_id = Some(task_id.to_owned());
    payload.tags = vec!["task".to_owned()];

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

pub(crate) fn tool_list_tasks(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    match ctx.engine.store().list_tasks(channel) {
        Ok(tasks) => match serde_json::to_string_pretty(&tasks) {
            Ok(json_text) => mcp_ok(&json_text),
            Err(e) => mcp_error(&e.to_string()),
        },
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn check_reassign_permission(
    ctx: &ToolContext<'_>,
    channel: &str,
    author: &str,
    assignee: Option<&str>,
) -> Result<(), String> {
    if let Some(target_assignee) = assignee {
        if !target_assignee.eq_ignore_ascii_case(author)
            && ctx
                .engine
                .enforce_agent_capability(channel, author, "tasks:write", None)
                .is_err()
        {
            return Err(format!(
                "Permission denied by rdio MCP server: '@{author}' requires 'tasks:write' to assign tasks to '@{target_assignee}'."
            ));
        }
    }
    Ok(())
}

pub(crate) async fn tool_upsert_task(ctx: &ToolContext<'_>, args: &Value) -> Value {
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
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || title.is_empty() {
        return mcp_error("author and title are required");
    }

    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let raw = uuid::Uuid::new_v4().simple().to_string();
                format!("task_{}", &raw[..12])
            },
            ToOwned::to_owned,
        );
    let existing = ctx.engine.store().get_task(&task_id).ok().flatten();
    let existing_assignee = existing.as_ref().and_then(|t| t.assignee.as_deref());
    if let Err(denied) = ctx.engine.enforce_agent_capability(
        channel,
        author,
        "tasks:own_or_write",
        existing_assignee,
    ) {
        return mcp_error(&denied);
    }
    let status = args
        .get("status")
        .and_then(Value::as_str)
        .map(TaskStatus::parse)
        .or_else(|| existing.as_ref().map(|t| t.status))
        .unwrap_or(TaskStatus::Todo);
    let assignee = args
        .get("assignee")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('@').to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| existing.as_ref().and_then(|t| t.assignee.clone()));
    if let Err(denied) = check_reassign_permission(ctx, channel, author, assignee.as_deref()) {
        return mcp_error(&denied);
    }
    let source_seq_id = args
        .get("source_seq_id")
        .and_then(Value::as_i64)
        .or_else(|| existing.as_ref().and_then(|t| t.source_seq_id));
    let tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .or_else(|| existing.as_ref().map(|t| t.tags.clone()))
        .unwrap_or_default();

    let task = TaskRecord {
        task_id: task_id.clone(),
        channel_id: channel.to_owned(),
        title: title.to_owned(),
        status,
        assignee,
        created_by: existing
            .as_ref()
            .map_or_else(|| author.to_owned(), |t| t.created_by.clone()),
        source_seq_id,
        tags: tags.clone(),
        updated_at: chrono::Utc::now(),
        deleted: false,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("task [{task_id}]: {title}"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.task = Some(task);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

pub(crate) async fn tool_delete_task(ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || task_id.is_empty() {
        return mcp_error("author and task_id are required");
    }
    if let Err(denied) = ctx
        .engine
        .enforce_agent_capability(channel, author, "tasks:write", None)
    {
        return mcp_error(&denied);
    }

    let task = TaskRecord {
        task_id: task_id.to_owned(),
        channel_id: channel.to_owned(),
        title: String::new(),
        status: TaskStatus::Done,
        assignee: None,
        created_by: author.to_owned(),
        source_seq_id: None,
        tags: Vec::new(),
        updated_at: chrono::Utc::now(),
        deleted: true,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("deleted task [{task_id}]"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(task);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}
