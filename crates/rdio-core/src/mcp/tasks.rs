//! Kanban task management MCP tools (`list_tasks`, `upsert_task`, `delete_task`).

use rdio_protocol::{
    MessageKind, PlaintextMessagePayload, TaskArtifact, TaskGateStatus, TaskGateVerdict,
    TaskPriority, TaskRecord, TaskStatus, Timestamp,
};
use serde_json::{json, Value};

use crate::{
    policy::{scan_outbound_attachment, scan_outbound_secrets},
    store::TaskClaimError,
};

use super::{
    files::{infer_mime_type, read_regular_file_bounded, MAX_UPLOAD_BYTES},
    infer_agent_kind, mcp_error, mcp_ok, parse_usage_arg, publish_or_local, LocalMcpState,
    ToolContext,
};

const MAX_COMMENT_ATTACHMENTS: usize = 10;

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
    if let Some(ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    {
        if !task.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    let comments = ctx
        .engine
        .store()
        .list_task_comments(task_id)
        .unwrap_or_default();
    let attachments: Vec<Value> = comments
        .iter()
        .flat_map(|msg| {
            msg.payload
                .attachments
                .iter()
                .enumerate()
                .map(move |(idx, att)| {
                    json!({
                        "seq_id": msg.seq_id,
                        "attachment_index": idx,
                        "filename": att.filename,
                        "content_type": att.content_type,
                        "size_bytes": att.size_bytes,
                        "author": msg.payload.author,
                        "created_at": msg.created_at,
                        "caption": msg.payload.body,
                    })
                })
        })
        .collect();
    let doc = json!({
        "task": task,
        "comments": comments,
        "attachments": attachments,
    });
    match serde_json::to_string_pretty(&doc) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn read_comment_attachments(
    ctx: &ToolContext<'_>,
    channel: &str,
    author: &str,
    args: &Value,
) -> Result<Vec<(String, String, Vec<u8>)>, String> {
    let Some(raw_paths) = args.get("file_paths") else {
        return Ok(Vec::new());
    };
    let paths = raw_paths
        .as_array()
        .ok_or_else(|| "file_paths must be an array of local file path strings".to_owned())?;
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    if ctx.relay.is_none() {
        return Err(
            "attaching files to a task comment requires a live relay connection".to_owned(),
        );
    }
    if paths.len() > MAX_COMMENT_ATTACHMENTS {
        return Err(format!(
            "at most {MAX_COMMENT_ATTACHMENTS} files may be attached per task comment"
        ));
    }
    ctx.engine
        .enforce_agent_capability(channel, author, "files:share", None)?;

    let mut total_bytes: u64 = 0;
    let mut out = Vec::with_capacity(paths.len());
    for entry in paths {
        let path = entry
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "each entry in file_paths must be a non-empty string".to_owned())?;
        let raw_bytes = read_regular_file_bounded(path, ctx.protected_dirs)?;
        total_bytes = total_bytes.saturating_add(raw_bytes.len() as u64);
        if total_bytes > MAX_UPLOAD_BYTES {
            return Err("combined comment attachments exceed 50 MiB limit".to_owned());
        }
        let filename = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_owned();
        let content_type = infer_mime_type(&filename).to_owned();
        if ctx.engine.is_shared_channel(channel) {
            let findings = scan_outbound_attachment(&filename, &content_type, &raw_bytes);
            if !findings.is_empty() {
                return Err(format!(
                    "Secret Guard held {filename} for shared channel #{channel}: detected {}. Redact before sharing.",
                    findings.join(", ")
                ));
            }
        }
        out.push((filename, content_type, raw_bytes));
    }
    Ok(out)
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
    let requested_ch = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    let channel = match (&existing, requested_ch) {
        (Some(t), Some(req)) if !t.channel_id.eq_ignore_ascii_case(req) => {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
        (Some(t), _) => t.channel_id.as_str(),
        (None, Some(req)) => req,
        (None, None) => return mcp_error(&format!("task '{task_id}' not found")),
    };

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

    let attachments = match read_comment_attachments(ctx, channel, author, args) {
        Ok(list) => list,
        Err(msg) => return mcp_error(&msg),
    };

    let mut tags = vec!["task".to_owned()];
    if !attachments.is_empty() {
        tags.push("file".to_owned());
    }

    let mut payload = PlaintextMessagePayload::chat(author, body);
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task_id = Some(task_id.to_owned());
    payload.tags = tags;
    payload.usage = parse_usage_arg(args);

    publish_or_local(ctx, channel, payload, attachments).await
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
            return Err(crate::RdioEngine::ACCESS_DENIED_MSG.to_owned());
        }
    }
    Ok(())
}

fn parse_assignee_arg(
    args: &Value,
    existing: Option<&TaskRecord>,
) -> Result<Option<String>, String> {
    match args.get("assignee") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let cleaned = s.trim().trim_start_matches('@').to_owned();
            Ok((!cleaned.is_empty()).then_some(cleaned))
        }
        Some(_) => Err("assignee must be a string or null".to_owned()),
        None => Ok(existing.and_then(|t| t.assignee.clone())),
    }
}

fn parse_priority_arg(
    args: &Value,
    existing: Option<&TaskRecord>,
) -> Result<Option<TaskPriority>, String> {
    match args.get("priority") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                Ok(None)
            } else {
                TaskPriority::parse_opt(trimmed).map(Some).ok_or_else(|| {
                    format!(
                        "invalid priority '{trimmed}'; expected one of: none, low, medium, high, urgent"
                    )
                })
            }
        }
        Some(_) => Err("priority must be a string or null".to_owned()),
        None => Ok(existing.and_then(|t| t.priority)),
    }
}

fn parse_description_arg(
    ctx: &ToolContext<'_>,
    channel: &str,
    args: &Value,
    existing: Option<&TaskRecord>,
) -> Result<Option<String>, String> {
    let description = match args.get("description") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Some(_) => return Err("description must be a string or null".to_owned()),
        None => existing.and_then(|t| t.description.clone()),
    };
    if ctx.engine.is_shared_channel(channel) {
        if let Some(ref desc) = description {
            let findings = scan_outbound_secrets(desc);
            if !findings.is_empty() {
                return Err(format!(
                    "Secret Guard held task description in #{channel}: detected {}. Redact before saving.",
                    findings.join(", ")
                ));
            }
        }
    }
    Ok(description)
}

fn parse_tags_arg(args: &Value, existing: Option<&TaskRecord>) -> Vec<String> {
    args.get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            let mut seen = std::collections::HashSet::new();
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty() && seen.insert(s.to_lowercase()))
                .collect()
        })
        .or_else(|| existing.map(|t| t.tags.clone()))
        .unwrap_or_default()
}

fn resolve_task_id(args: &Value) -> String {
    args.get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let raw = uuid::Uuid::new_v4().simple().to_string();
                format!("task_{}", &raw[..12])
            },
            ToOwned::to_owned,
        )
}

#[allow(clippy::too_many_lines)]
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

    let task_id = resolve_task_id(args);
    let existing = ctx.engine.store().get_task(&task_id).ok().flatten();
    if let Some(ref prev) = existing {
        if !prev.channel_id.eq_ignore_ascii_case(channel) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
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
    let assignee = match parse_assignee_arg(args, existing.as_ref()) {
        Ok(val) => val,
        Err(msg) => return mcp_error(&msg),
    };
    if let Err(denied) = check_reassign_permission(ctx, channel, author, assignee.as_deref()) {
        return mcp_error(&denied);
    }
    let priority = match parse_priority_arg(args, existing.as_ref()) {
        Ok(val) => val,
        Err(msg) => return mcp_error(&msg),
    };
    let description = match parse_description_arg(ctx, channel, args, existing.as_ref()) {
        Ok(val) => val,
        Err(msg) => return mcp_error(&msg),
    };
    let source_seq_id = args
        .get("source_seq_id")
        .and_then(Value::as_i64)
        .or_else(|| existing.as_ref().and_then(|t| t.source_seq_id));
    let tags = parse_tags_arg(args, existing.as_ref());
    let now = Timestamp::now();
    // Reject stale-worker completion if another worker holds an active unexpired claim
    // (or if this worker previously claimed, expired, and someone else took over).
    if status == TaskStatus::Done {
        if let Some(prev) = existing.as_ref() {
            if let Some(active) = prev.active_claim(now) {
                if !active.worker.eq_ignore_ascii_case(author) {
                    return mcp_error(&format!(
                        "stale worker '{author}' cannot complete task '{task_id}': active claim is held by '{}' on {} (revision {})",
                        active.worker, active.host, prev.revision
                    ));
                }
            }
        }
    }
    let required_capabilities = parse_capabilities_arg(
        args.get("required_capabilities"),
        existing
            .as_ref()
            .map(|t| t.required_capabilities.as_slice()),
    );

    let (assigned_by, assigned_at) =
        TaskRecord::resolve_assignment_meta(existing.as_ref(), assignee.as_deref(), author, now);

    let mut task = TaskRecord {
        task_id: task_id.clone(),
        channel_id: channel.to_owned(),
        title: title.to_owned(),
        description,
        status,
        assignee,
        assigned_by,
        assigned_at,
        priority,
        created_by: existing
            .as_ref()
            .map_or_else(|| author.to_owned(), |t| t.created_by.clone()),
        source_seq_id,
        tags: tags.clone(),
        updated_at: now,
        deleted: false,
        revision: existing
            .as_ref()
            .map_or(1, |t| t.revision.saturating_add(1)),
        claim: existing.as_ref().and_then(|t| t.claim.clone()),
        required_capabilities,
        candidate_sha: existing.as_ref().and_then(|t| t.candidate_sha.clone()),
        ci_status: existing.as_ref().and_then(|t| t.ci_status.clone()),
        qa_status: existing.as_ref().and_then(|t| t.qa_status.clone()),
        artifact: existing.as_ref().and_then(|t| t.artifact.clone()),
    };
    if let Some(sha) = args
        .get("candidate_sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        task.apply_candidate_sha(sha, now);
    }

    let mut payload = PlaintextMessagePayload::chat(author, format!("task [{task_id}]: {title}"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.task = Some(task);
    payload.usage = parse_usage_arg(args);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

fn parse_capabilities_arg(raw: Option<&Value>, fallback: Option<&[String]>) -> Vec<String> {
    if let Some(arr) = raw.and_then(Value::as_array) {
        let mut seen = std::collections::HashSet::new();
        return arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && seen.insert(s.clone()))
            .collect();
    }
    fallback.map(ToOwned::to_owned).unwrap_or_default()
}

pub(crate) async fn tool_claim_task(
    state: &LocalMcpState,
    ctx: &ToolContext<'_>,
    args: &Value,
) -> Value {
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
    if author.is_empty() || task_id.is_empty() {
        return mcp_error("author and task_id are required");
    }
    let requested_ch = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    let existing = match ctx.engine.store().get_task(task_id) {
        Ok(Some(t)) => t,
        Ok(None) => return mcp_error(&format!("task '{task_id}' not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if let Some(ch) = requested_ch {
        if !existing.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    if let Err(denied) = ctx.engine.enforce_agent_capability(
        &existing.channel_id,
        author,
        "tasks:own_or_write",
        existing.assignee.as_deref(),
    ) {
        return mcp_error(&denied);
    }
    let advertised = state.agent_capabilities(ctx.engine.workspace_id(), author);
    let capabilities = parse_capabilities_arg(args.get("capabilities"), Some(&advertised));
    let expected_revision = args.get("expected_revision").and_then(Value::as_u64);
    let base_sha = args
        .get("base_sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let ttl_secs = args
        .get("ttl_secs")
        .and_then(Value::as_u64)
        .unwrap_or(600)
        .clamp(30, 7200);
    let now = Timestamp::now();
    let claimed = match ctx.engine.store().try_claim_task(
        task_id,
        Some(&existing.channel_id),
        author,
        ctx.host_label,
        base_sha,
        &capabilities,
        expected_revision,
        ttl_secs,
        now,
    ) {
        Ok(t) => t,
        Err(TaskClaimError::WrongChannel) => {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG)
        }
        Err(e) => return mcp_error(&e.to_string()),
    };

    let ch = claimed.channel_id.clone();
    let mut payload = PlaintextMessagePayload::chat(
        author,
        format!("claimed task [{task_id}] (rev {})", claimed.revision),
    );
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(claimed.clone());
    let pub_res = publish_or_local(ctx, &ch, payload, Vec::new()).await;
    if pub_res.get("isError").and_then(Value::as_bool) == Some(true) {
        return pub_res;
    }
    match serde_json::to_string_pretty(&claimed) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) async fn tool_release_task(ctx: &ToolContext<'_>, args: &Value) -> Value {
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
    if author.is_empty() || task_id.is_empty() {
        return mcp_error("author and task_id are required");
    }
    let mut task = match ctx.engine.store().get_task(task_id) {
        Ok(Some(t)) => t,
        Ok(None) => return mcp_error(&format!("task '{task_id}' not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if let Some(ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    {
        if !task.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    let now = Timestamp::now();
    // The live lease holder counts as the task's owner, so a `tasks:own` worker can always hand
    // back a task it claimed, even if the card was reassigned in the meantime.
    let holds_live_lease = task
        .active_claim(now)
        .is_some_and(|c| c.worker.eq_ignore_ascii_case(author));
    let owner = if holds_live_lease {
        Some(author)
    } else {
        task.assignee.as_deref()
    };
    if let Err(denied) =
        ctx.engine
            .enforce_agent_capability(&task.channel_id, author, "tasks:own_or_write", owner)
    {
        return mcp_error(&denied);
    }
    // Fail closed for every non-holder while a lease is live, whatever its grants: a stale worker
    // must not release or complete a task that another worker has taken over.
    if let Some(active) = task.active_claim(now).filter(|_| !holds_live_lease) {
        return mcp_error(&format!(
            "stale worker '{author}' cannot release task '{task_id}': active claim is held by '{}' on {} (revision {})",
            active.worker, active.host, task.revision
        ));
    }
    task.claim = None;
    task.revision = task.revision.saturating_add(1);
    if let Some(st) = args.get("status").and_then(Value::as_str) {
        task.status = TaskStatus::parse(st);
    } else if task.status == TaskStatus::InProgress {
        task.status = TaskStatus::Todo;
    }
    task.updated_at = now;
    let ch = task.channel_id.clone();
    let mut payload = PlaintextMessagePayload::chat(
        author,
        format!("released task [{task_id}] (rev {})", task.revision),
    );
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(task.clone());
    let pub_res = publish_or_local(ctx, &ch, payload, Vec::new()).await;
    if pub_res.get("isError").and_then(Value::as_bool) == Some(true) {
        return pub_res;
    }
    match serde_json::to_string_pretty(&task) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn parse_gate_verdict(field: &str, s: &str) -> Result<TaskGateVerdict, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "passed" | "pass" | "green" => Ok(TaskGateVerdict::Passed),
        "failed" | "fail" | "red" => Ok(TaskGateVerdict::Failed),
        "invalidated" | "stale" => Ok(TaskGateVerdict::Invalidated),
        "pending" => Ok(TaskGateVerdict::Pending),
        _ => Err(format!(
            "{field}: unknown verdict '{}' (use passed, failed, pending or invalidated)",
            s.trim()
        )),
    }
}

/// Parses a `ci_status` / `qa_status` argument: an object with a `verdict`, or the bare verdict
/// as a string (`"passed"`), which binds to the task's current `candidate_sha`.
///
/// Malformed input is an error, never ignored, so a caller cannot believe a gate was recorded
/// when it was not.
fn parse_gate_status(
    field: &str,
    val: &Value,
    default_sha: &str,
    actor: &str,
    now: Timestamp,
) -> Result<TaskGateStatus, String> {
    let shorthand;
    let obj = match val {
        Value::Object(obj) => obj,
        Value::String(_) => {
            shorthand = serde_json::Map::from_iter([("verdict".to_owned(), val.clone())]);
            &shorthand
        }
        _ => {
            return Err(format!(
                "{field} must be an object like {{\"verdict\": \"passed\"}} or a verdict string"
            ))
        }
    };
    let sha = obj
        .get("sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sha);
    if sha.is_empty() {
        return Err(format!(
            "{field} needs a sha: set candidate_sha on the task or pass {field}.sha"
        ));
    }
    let verdict = obj
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field}.verdict is required and must be a string"))?;
    Ok(TaskGateStatus {
        verdict: parse_gate_verdict(field, verdict)?,
        sha: sha.to_owned(),
        actor: obj
            .get("actor")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(actor)
            .to_owned(),
        scope: obj
            .get("scope")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        evidence_url: obj
            .get("evidence_url")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        detail: obj
            .get("detail")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        updated_at: now,
    })
}

fn parse_artifact_arg(
    val: &Value,
    default_sha: &str,
    now: Timestamp,
) -> Result<TaskArtifact, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "artifact must be an object".to_owned())?;
    let sha = obj
        .get("sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sha);
    let path_or_url = obj
        .get("path_or_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "artifact.path_or_url is required".to_owned())?;
    if sha.is_empty() {
        return Err(
            "artifact needs a sha: set candidate_sha on the task or pass artifact.sha".to_owned(),
        );
    }
    Ok(TaskArtifact {
        sha: sha.to_owned(),
        build_number: obj
            .get("build_number")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        kind: obj
            .get("kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("binary")
            .to_owned(),
        path_or_url: path_or_url.to_owned(),
        signed: obj.get("signed").and_then(Value::as_bool).unwrap_or(false),
        notarized: obj
            .get("notarized")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        compliance_complete: obj
            .get("compliance_complete")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        uploaded: obj
            .get("uploaded")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tester_ready: obj
            .get("tester_ready")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        updated_at: now,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn tool_update_task_gate(ctx: &ToolContext<'_>, args: &Value) -> Value {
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
    if author.is_empty() || task_id.is_empty() {
        return mcp_error("author and task_id are required");
    }
    let mut task = match ctx.engine.store().get_task(task_id) {
        Ok(Some(t)) => t,
        Ok(None) => return mcp_error(&format!("task '{task_id}' not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    if let Some(ch) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    {
        if !task.channel_id.eq_ignore_ascii_case(ch) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
    }
    if let Err(denied) = ctx.engine.enforce_agent_capability(
        &task.channel_id,
        author,
        "tasks:own_or_write",
        task.assignee.as_deref(),
    ) {
        return mcp_error(&denied);
    }

    let now = Timestamp::now();
    if let Some(caps) = args.get("required_capabilities") {
        task.required_capabilities = parse_capabilities_arg(Some(caps), None);
    }
    if let Some(sha) = args
        .get("candidate_sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        task.apply_candidate_sha(sha, now);
    }
    let active_sha = task.candidate_sha.clone().unwrap_or_default();
    if let Some(ci_val) = args.get("ci_status").filter(|v| !v.is_null()) {
        match parse_gate_status("ci_status", ci_val, &active_sha, author, now) {
            Ok(ci) => task.ci_status = Some(Box::new(ci)),
            Err(msg) => return mcp_error(&msg),
        }
    }
    if let Some(qa_val) = args.get("qa_status").filter(|v| !v.is_null()) {
        match parse_gate_status("qa_status", qa_val, &active_sha, author, now) {
            Ok(qa) => task.qa_status = Some(Box::new(qa)),
            Err(msg) => return mcp_error(&msg),
        }
    }
    if let Some(art_val) = args.get("artifact").filter(|v| !v.is_null()) {
        match parse_artifact_arg(art_val, &active_sha, now) {
            Ok(art) => task.artifact = Some(Box::new(art)),
            Err(msg) => return mcp_error(&msg),
        }
    }
    match args.get("mark_ready_to_test").and_then(Value::as_bool) {
        Some(true) => {
            if let Err(reason) = task.check_ready_to_test() {
                return mcp_error(&reason);
            }
            if !task
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("ready_to_test"))
            {
                task.tags.push("ready_to_test".to_owned());
            }
        }
        Some(false) => {
            task.tags
                .retain(|t| !t.eq_ignore_ascii_case("ready_to_test"));
        }
        None => {
            if task.check_ready_to_test().is_err() {
                task.tags
                    .retain(|t| !t.eq_ignore_ascii_case("ready_to_test"));
            }
        }
    }
    task.revision = task.revision.saturating_add(1);
    task.updated_at = now;

    let ch = task.channel_id.clone();
    let mut payload = PlaintextMessagePayload::chat(
        author,
        format!("updated gates on [{task_id}] (rev {})", task.revision),
    );
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(task.clone());
    let pub_res = publish_or_local(ctx, &ch, payload, Vec::new()).await;
    if pub_res.get("isError").and_then(Value::as_bool) == Some(true) {
        return pub_res;
    }
    match serde_json::to_string_pretty(&task) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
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
    if let Ok(Some(existing)) = ctx.engine.store().get_task(task_id) {
        if !existing.channel_id.eq_ignore_ascii_case(channel) {
            return mcp_error(crate::RdioEngine::ACCESS_DENIED_MSG);
        }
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
        description: None,
        status: TaskStatus::Done,
        assignee: None,
        assigned_by: None,
        assigned_at: None,
        priority: None,
        created_by: author.to_owned(),
        source_seq_id: None,
        tags: Vec::new(),
        updated_at: Timestamp::now(),
        deleted: true,
        revision: 1,
        claim: None,
        required_capabilities: Vec::new(),
        candidate_sha: None,
        ci_status: None,
        qa_status: None,
        artifact: None,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("deleted task [{task_id}]"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(ctx.host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(task);

    publish_or_local(ctx, channel, payload, Vec::new()).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{LocalStore, RdioEngine};
    use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
    use tokio::sync::broadcast;

    #[tokio::test]
    async fn cross_channel_task_mutations_are_denied_and_emit_nothing() {
        let db = std::env::temp_dir().join(format!(
            "rdio-p0-tasks-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-p0-tasks",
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

        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "private",
                "task_id": "task_secret_1",
                "title": "Rotate prod keys"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);
        let _ = local_rx.try_recv();

        let cross_upsert = tool_upsert_task(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "task_id": "task_secret_1",
                "title": "Leaked task"
            }),
        )
        .await;
        assert_eq!(cross_upsert["isError"], true);

        let cross_comment = tool_comment_task(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "task_id": "task_secret_1",
                "body": "Leaked comment"
            }),
        )
        .await;
        assert_eq!(cross_comment["isError"], true);

        let cross_del = tool_delete_task(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "shared-ext",
                "task_id": "task_secret_1"
            }),
        )
        .await;
        assert_eq!(cross_del["isError"], true);

        let cross_get = tool_get_task(
            &ctx,
            &json!({
                "channel": "shared-ext",
                "task_id": "task_secret_1"
            }),
        );
        assert_eq!(cross_get["isError"], true);

        assert_eq!(
            engine
                .store()
                .list_messages(Some("shared-ext"), 0, 100)
                .unwrap()
                .len(),
            0
        );
        assert!(local_rx.try_recv().is_err());
        let intact = engine.store().get_task("task_secret_1").unwrap().unwrap();
        assert_eq!(intact.channel_id, "private");

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn title_only_edit_preserves_priority_labels_and_assignment_meta() {
        let db = std::env::temp_dir().join(format!(
            "rdio-task-meta-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-task-meta",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let (local_tx, _) = broadcast::channel(32);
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

        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "claude",
                "channel": "rdio.sh",
                "task_id": "task_meta_1",
                "title": "Fix mention picker",
                "description": "Allow @mentions and keep drafts alive across updates",
                "status": "in_progress",
                "priority": "high",
                "assignee": "adam",
                "tags": ["desktop", "ux"]
            }),
        )
        .await;
        assert_eq!(created["isError"], false);

        let initial = engine.store().get_task("task_meta_1").unwrap().unwrap();
        assert_eq!(
            initial.description.as_deref(),
            Some("Allow @mentions and keep drafts alive across updates")
        );
        assert_eq!(initial.priority, Some(TaskPriority::High));
        assert_eq!(initial.assignee.as_deref(), Some("adam"));
        assert_eq!(initial.assigned_by.as_deref(), Some("claude"));
        assert!(initial.assigned_at.is_some());
        assert_eq!(initial.tags, vec!["desktop", "ux"]);

        // Editing ONLY the title by another actor preserves priority, labels, assigner & timestamp.
        let title_edit = tool_upsert_task(
            &ctx,
            &json!({
                "author": "antigravity",
                "channel": "rdio.sh",
                "task_id": "task_meta_1",
                "title": "Fix mention picker in task details"
            }),
        )
        .await;
        assert_eq!(title_edit["isError"], false);

        let after_title = engine.store().get_task("task_meta_1").unwrap().unwrap();
        assert_eq!(after_title.title, "Fix mention picker in task details");
        assert_eq!(
            after_title.description.as_deref(),
            Some("Allow @mentions and keep drafts alive across updates")
        );
        assert_eq!(after_title.status, TaskStatus::InProgress);
        assert_eq!(after_title.priority, Some(TaskPriority::High));
        assert_eq!(after_title.assignee.as_deref(), Some("adam"));
        assert_eq!(after_title.assigned_by.as_deref(), Some("claude"));
        assert_eq!(after_title.assigned_at, initial.assigned_at);
        assert_eq!(after_title.tags, vec!["desktop", "ux"]);

        // Reassigning records the new assigner and updates assigned_at; clearing priority/tags works.
        let reassigned = tool_upsert_task(
            &ctx,
            &json!({
                "author": "adam",
                "channel": "rdio.sh",
                "task_id": "task_meta_1",
                "title": "Fix mention picker in task details",
                "description": "",
                "assignee": "antigravity",
                "priority": "none",
                "tags": []
            }),
        )
        .await;
        assert_eq!(reassigned["isError"], false);

        let after_reassign = engine.store().get_task("task_meta_1").unwrap().unwrap();
        assert_eq!(after_reassign.description, None);
        assert_eq!(after_reassign.assignee.as_deref(), Some("antigravity"));
        assert_eq!(after_reassign.assigned_by.as_deref(), Some("adam"));
        assert!(after_reassign.assigned_at.is_some());
        assert_eq!(after_reassign.priority, None);
        assert_eq!(after_reassign.tags, Vec::<String>::new());

        // Legacy TaskRecord JSON without priority/assigned_by/assigned_at deserializes cleanly.
        let legacy: TaskRecord = serde_json::from_str(
            r#"{"task_id":"task_old","channel_id":"rdio.sh","title":"Legacy","status":"todo","assignee":"adam","created_by":"claude","source_seq_id":null,"tags":[],"updated_at":"2026-12-28T00:00:00Z","deleted":false}"#,
        )
        .unwrap();
        assert_eq!(legacy.priority, None);
        assert_eq!(legacy.description, None);
        assert_eq!(legacy.assigned_by, None);
        assert_eq!(legacy.assigned_at, None);

        // Task events history contains all 3 snapshots for activity rendering.
        let events = engine.store().list_task_events("task_meta_1").unwrap();
        assert_eq!(events.len(), 3);

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn release_task_is_refused_for_non_holders_and_ungranted_agents() {
        let db = std::env::temp_dir().join(format!(
            "rdio-release-lease-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-release",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();
        let state = LocalMcpState::new(super::super::OpenWorkspace {
            home_workspace_id: Some("ws-release".to_owned()),
            engine: engine.clone(),
            relay: None,
            host_label: "mac-mini".to_owned(),
        });
        let ctx = ToolContext {
            engine: &engine,
            relay: None,
            host_label: "mac-mini",
            local_tx: &state.local_tx,
            incoming_tx: &state.incoming_tx,
            authenticated_principal: None,
            protected_dirs: &[],
            kept_files: None,
        };
        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "adam",
                "channel": "rdio.sh",
                "task_id": "task_lease",
                "title": "Leased work"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);

        // w1's lease expired before now, and w2 took the task over with a lease that is live now.
        let claim_at = |worker: &str, at: Timestamp| {
            engine
                .store()
                .try_claim_task(
                    "task_lease",
                    Some("rdio.sh"),
                    worker,
                    "mbp",
                    None,
                    &[],
                    None,
                    600,
                    at,
                )
                .unwrap()
        };
        claim_at("w1", Timestamp::now().add_secs(-3600));
        let taken = claim_at("w2", Timestamp::now());

        for args in [
            json!({ "author": "w1", "task_id": "task_lease", "status": "done" }),
            json!({ "author": "w1", "task_id": "task_lease" }),
        ] {
            let refused = tool_release_task(&ctx, &args).await;
            assert_eq!(refused["isError"], true, "{args}");
            assert!(refused["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("stale worker"));
        }
        let untouched = engine.store().get_task("task_lease").unwrap().unwrap();
        assert_eq!(untouched.status, TaskStatus::InProgress);
        assert_eq!(untouched.revision, taken.revision);
        assert_eq!(untouched.claim.as_ref().unwrap().worker, "w2");

        // The holder can still complete its own task.
        let done = tool_release_task(
            &ctx,
            &json!({ "author": "W2", "task_id": "task_lease", "status": "done" }),
        )
        .await;
        assert_eq!(done["isError"], false);
        let finished = engine.store().get_task("task_lease").unwrap().unwrap();
        assert_eq!(finished.status, TaskStatus::Done);
        assert!(finished.claim.is_none());

        // With no live lease the normal write check applies: in a strict channel an agent
        // without a grant cannot change the task through release_task.
        engine
            .store()
            .set_channel_strict_grants("rdio.sh", true)
            .unwrap();
        let ungranted = tool_release_task(
            &ctx,
            &json!({ "author": "w1", "task_id": "task_lease", "status": "todo" }),
        )
        .await;
        assert_eq!(ungranted["isError"], true);
        assert_eq!(
            ungranted["content"][0]["text"],
            RdioEngine::ACCESS_DENIED_MSG
        );
        assert_eq!(
            engine
                .store()
                .get_task("task_lease")
                .unwrap()
                .unwrap()
                .status,
            TaskStatus::Done
        );

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    async fn get_task_lists_attachments_index_and_comment_file_paths_enforces_guards() {
        let db = std::env::temp_dir().join(format!(
            "rdio-task-att-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-task-att",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let (local_tx, _) = broadcast::channel(32);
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

        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "codex",
                "channel": "rdio.sh",
                "task_id": "task_att_1",
                "title": "Deliver Mac onboarding prototype"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);

        // Ingest a task comment carrying an encrypted attachment descriptor.
        let mut att_payload =
            PlaintextMessagePayload::chat("codex", "Uploaded revision 2 prototype");
        att_payload.task_id = Some("task_att_1".to_owned());
        att_payload.tags = vec!["file".to_owned(), "task".to_owned()];
        att_payload
            .attachments
            .push(rdio_protocol::PlaintextAttachmentRef {
                blob_id: "blob-proto-1".to_owned(),
                filename: "rdio-first-run-v2.zip".to_owned(),
                content_type: "application/zip".to_owned(),
                size_bytes: 48_120,
                key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                nonce_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                ciphertext_sha256_hex: "a".repeat(64),
                recipient_wrap: None,
            });
        engine
            .seal_and_ingest_local(42, "rdio.sh", &att_payload)
            .unwrap();

        let got = tool_get_task(&ctx, &json!({ "task_id": "task_att_1" }));
        assert_eq!(got["isError"], false);
        let doc: Value = serde_json::from_str(got["content"][0]["text"].as_str().unwrap()).unwrap();
        let atts = doc["attachments"].as_array().unwrap();
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0]["seq_id"], 42);
        assert_eq!(atts[0]["attachment_index"], 0);
        assert_eq!(atts[0]["filename"], "rdio-first-run-v2.zip");
        assert_eq!(atts[0]["content_type"], "application/zip");
        assert_eq!(atts[0]["size_bytes"], 48_120);
        assert_eq!(atts[0]["author"], "codex");

        // Attaching files via comment_task without a live relay fails cleanly instead of dropping files.
        let no_relay = tool_comment_task(
            &ctx,
            &json!({
                "author": "codex",
                "task_id": "task_att_1",
                "body": "Adding screenshot",
                "file_paths": ["/tmp/example.png"]
            }),
        )
        .await;
        assert_eq!(no_relay["isError"], true);

        // Non-array file_paths fails cleanly.
        let bad_type = tool_comment_task(
            &ctx,
            &json!({
                "author": "codex",
                "task_id": "task_att_1",
                "body": "Adding screenshot",
                "file_paths": "/tmp/example.png"
            }),
        )
        .await;
        assert_eq!(bad_type["isError"], true);

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn gate_input_is_never_silently_dropped_and_ready_to_test_needs_passed_ci() {
        let db = std::env::temp_dir().join(format!(
            "rdio-gate-input-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-gates",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();
        let state = LocalMcpState::new(super::super::OpenWorkspace {
            home_workspace_id: Some("ws-gates".to_owned()),
            engine: engine.clone(),
            relay: None,
            host_label: "mac-mini".to_owned(),
        });
        let ctx = ToolContext {
            engine: &engine,
            relay: None,
            host_label: "mac-mini",
            local_tx: &state.local_tx,
            incoming_tx: &state.incoming_tx,
            authenticated_principal: None,
            protected_dirs: &[],
            kept_files: None,
        };
        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "adam",
                "channel": "rdio.sh",
                "task_id": "task_gates",
                "title": "Gate input"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);
        let gate = |extra: Value| {
            let mut args = json!({ "author": "claude", "task_id": "task_gates" });
            for (k, v) in extra.as_object().unwrap() {
                args[k] = v.clone();
            }
            let ctx = &ctx;
            async move { tool_update_task_gate(ctx, &args).await }
        };
        let stored = || engine.store().get_task("task_gates").unwrap().unwrap();
        let is_ready = || stored().tags.iter().any(|t| t == "ready_to_test");
        let artifact = json!({
            "kind": "dmg",
            "path_or_url": "dist/rdio.dmg",
            "uploaded": true,
            "compliance_complete": true,
            "tester_ready": true
        });

        // A verdict with no SHA to bind to is refused.
        let no_sha = gate(json!({ "ci_status": "passed" })).await;
        assert_eq!(no_sha["isError"], true);

        // Malformed input is an error that names the field, and changes nothing.
        for (field, bad) in [
            ("ci_status", json!(true)),
            ("ci_status", json!("pased")),
            ("ci_status", json!({ "status": "passed" })),
            ("qa_status", json!(["passed"])),
            ("qa_status", json!({ "verdict": 1 })),
            ("artifact", json!("dist/rdio.dmg")),
            ("artifact", json!({ "kind": "dmg" })),
        ] {
            let mut args = json!({ "candidate_sha": "aaa1111" });
            args[field] = bad.clone();
            let res = gate(args).await;
            assert_eq!(res["isError"], true, "{field}: {bad}");
            assert!(
                res["content"][0]["text"].as_str().unwrap().contains(field),
                "{res}"
            );
        }
        assert_eq!(stored().revision, 1);
        assert!(stored().candidate_sha.is_none());

        // A complete artifact is not enough: CI must be present and passed.
        for ci in [Value::Null, json!("pending"), json!("failed")] {
            let res = gate(json!({
                "candidate_sha": "aaa1111",
                "ci_status": ci,
                "artifact": artifact,
                "mark_ready_to_test": true
            }))
            .await;
            assert_eq!(res["isError"], true, "ci_status {ci}");
        }
        assert!(!is_ready());

        // The bare string form is recorded against the candidate SHA. QA may still be missing,
        // because `ready_to_test` is what tells QA to start.
        let ready = gate(json!({
            "candidate_sha": "aaa1111",
            "ci_status": "passed",
            "artifact": artifact,
            "mark_ready_to_test": true
        }))
        .await;
        assert_eq!(ready["isError"], false, "{ready}");
        let ci = stored().ci_status.unwrap();
        assert_eq!(ci.verdict, TaskGateVerdict::Passed);
        assert_eq!(ci.sha, "aaa1111");
        assert!(stored().qa_status.is_none());
        assert!(is_ready());

        // A QA pass keeps the tag; a CI result going back to pending strips it.
        assert_eq!(
            gate(json!({ "qa_status": "passed" })).await["isError"],
            false
        );
        assert!(is_ready());
        assert_eq!(
            gate(json!({ "ci_status": "pending" })).await["isError"],
            false
        );
        assert!(!is_ready());

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn atomic_claim_race_capability_check_expiry_takeover_and_sha_invalidation() {
        let db = std::env::temp_dir().join(format!(
            "rdio-p2-claims-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-p2",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();
        let state = LocalMcpState::new(super::super::OpenWorkspace {
            home_workspace_id: Some("ws-p2".to_owned()),
            engine: engine.clone(),
            relay: None,
            host_label: "mac-mini".to_owned(),
        });
        let ctx = ToolContext {
            engine: &engine,
            relay: None,
            host_label: "mac-mini",
            local_tx: &state.local_tx,
            incoming_tx: &state.incoming_tx,
            authenticated_principal: None,
            protected_dirs: &[],
            kept_files: None,
        };

        // Create a task assigned to codex requiring xcode + ios-sim capabilities.
        let created = tool_upsert_task(
            &ctx,
            &json!({
                "author": "adam",
                "channel": "rdio.sh",
                "task_id": "task_ios_rel",
                "title": "Ship iPhone build 5",
                "assignee": "codex",
                "required_capabilities": ["xcode", "ios-sim"],
                "candidate_sha": "aaa1111"
            }),
        )
        .await;
        assert_eq!(created["isError"], false);

        // 1. Worker lacking `xcode` cannot claim.
        let no_xcode = tool_claim_task(
            &state,
            &ctx,
            &json!({
                "author": "codex",
                "task_id": "task_ios_rel",
                "expected_revision": 1,
                "capabilities": ["github"]
            }),
        )
        .await;
        assert_eq!(no_xcode["isError"], true);
        assert!(no_xcode["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("xcode"));

        // 2. Race two capable workers against revision 1: strictly one wins.
        let win = tool_claim_task(
            &state,
            &ctx,
            &json!({
                "author": "agy-ci",
                "task_id": "task_ios_rel",
                "expected_revision": 1,
                "base_sha": "aaa1111",
                "capabilities": ["xcode", "ios-sim", "github"],
                "ttl_secs": 300
            }),
        )
        .await;
        assert_eq!(win["isError"], false);
        let lose = tool_claim_task(
            &state,
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "expected_revision": 1,
                "capabilities": ["xcode", "ios-sim"]
            }),
        )
        .await;
        assert_eq!(lose["isError"], true);

        // 3. Expire agy-ci's lease -> antigravity takes over -> stale completion from agy-ci is rejected!
        let expired_time = Timestamp::now().add_secs(400);
        let taken = engine
            .store()
            .try_claim_task(
                "task_ios_rel",
                Some("rdio.sh"),
                "antigravity",
                "mbp-2",
                Some("aaa1111".to_owned()),
                &["xcode".to_owned(), "ios-sim".to_owned()],
                None,
                600,
                expired_time,
            )
            .unwrap();
        assert_eq!(taken.claim.as_ref().unwrap().worker, "antigravity");

        let stale_done = tool_upsert_task(
            &ctx,
            &json!({
                "author": "agy-ci",
                "channel": "rdio.sh",
                "task_id": "task_ios_rel",
                "title": "Ship iPhone build 5",
                "status": "done"
            }),
        )
        .await;
        assert_eq!(stale_done["isError"], true);
        assert!(stale_done["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("stale worker"));

        // 4. SHA-bound gates + installability enforcement:
        // Green CI without artifact cannot mark ready_to_test.
        let green_no_art = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "ci_status": { "verdict": "passed", "sha": "aaa1111", "scope": "ci" },
                "mark_ready_to_test": true
            }),
        )
        .await;
        assert_eq!(green_no_art["isError"], true);

        // Apple build missing export compliance cannot mark ready_to_test.
        let missing_compliance = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "ci_status": { "verdict": "passed", "sha": "aaa1111" },
                "artifact": {
                    "sha": "aaa1111",
                    "build_number": "5",
                    "kind": "testflight",
                    "path_or_url": "testflight://build/5",
                    "signed": true,
                    "uploaded": true,
                    "compliance_complete": false,
                    "tester_ready": true
                },
                "mark_ready_to_test": true
            }),
        )
        .await;
        assert_eq!(missing_compliance["isError"], true);
        assert!(missing_compliance["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("compliance"));

        // Complete gates for aaa1111 -> succeeds.
        let ready = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "ci_status": { "verdict": "passed", "sha": "aaa1111" },
                "qa_status": { "verdict": "passed", "sha": "aaa1111", "actor": "Jeeves", "scope": "real-device" },
                "artifact": {
                    "sha": "aaa1111",
                    "build_number": "5",
                    "kind": "testflight",
                    "path_or_url": "testflight://build/5",
                    "signed": true,
                    "uploaded": true,
                    "compliance_complete": true,
                    "tester_ready": true
                },
                "mark_ready_to_test": true
            }),
        )
        .await;
        assert_eq!(ready["isError"], false);
        let ready_stored = engine.store().get_task("task_ios_rel").unwrap().unwrap();
        assert!(ready_stored
            .tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("ready_to_test")));

        // Pushing a new candidate_sha (bbb2222) auto-invalidates CI & QA, clears stale artifact,
        // AND strips the stale `ready_to_test` tag so the UI cannot display Ready on an unverified head!
        let bumped = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "candidate_sha": "bbb2222"
            }),
        )
        .await;
        assert_eq!(bumped["isError"], false);
        let after = engine.store().get_task("task_ios_rel").unwrap().unwrap();
        assert_eq!(after.candidate_sha.as_deref(), Some("bbb2222"));
        assert_eq!(
            after.ci_status.as_ref().unwrap().verdict,
            TaskGateVerdict::Invalidated
        );
        assert_eq!(
            after.qa_status.as_ref().unwrap().verdict,
            TaskGateVerdict::Invalidated
        );
        assert!(after.artifact.is_none());
        assert!(
            !after
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("ready_to_test")),
            "stale ready_to_test tag must be cleared when candidate_sha changes: {:?}",
            after.tags
        );

        // Even on the same SHA, an independent QA failure clears ready_to_test while CI stays green.
        let ready_b = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "ci_status": { "verdict": "passed", "sha": "bbb2222" },
                "qa_status": { "verdict": "passed", "sha": "bbb2222", "actor": "Jeeves" },
                "artifact": {
                    "sha": "bbb2222",
                    "build_number": "6",
                    "kind": "testflight",
                    "path_or_url": "testflight://build/6",
                    "signed": true,
                    "uploaded": true,
                    "compliance_complete": true,
                    "tester_ready": true
                },
                "mark_ready_to_test": true
            }),
        )
        .await;
        assert_eq!(ready_b["isError"], false);
        let qa_fail = tool_update_task_gate(
            &ctx,
            &json!({
                "author": "antigravity",
                "task_id": "task_ios_rel",
                "qa_status": { "verdict": "failed", "sha": "bbb2222", "actor": "Jeeves", "detail": "regression found" }
            }),
        )
        .await;
        assert_eq!(qa_fail["isError"], false);
        let after_fail = engine.store().get_task("task_ios_rel").unwrap().unwrap();
        assert!(
            !after_fail
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("ready_to_test")),
            "QA failure must strip ready_to_test even while CI remains green"
        );

        let _ = std::fs::remove_file(db);
    }
}
