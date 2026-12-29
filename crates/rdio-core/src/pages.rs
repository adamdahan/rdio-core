//! Shared Markdown block splitting, surgical block operations, and deterministic concurrent-edit
//! replay merging for E2EE collaborative pages.

use rdio_protocol::{PageBlockEdit, PageBlockOp, PageEditMergeMode, PageRecord};

/// Maximum UTF-8 byte length of a page title.
pub const MAX_PAGE_TITLE_BYTES: usize = 512;
/// Maximum UTF-8 byte length of a single edited Markdown block.
pub const MAX_PAGE_BLOCK_BYTES: usize = 128 * 1024;
/// Maximum UTF-8 byte length of a page's Markdown body (fits safely inside the relay's 1.5 MiB
/// WebSocket frame limit after encryption and base64 framing).
pub const MAX_PAGE_BODY_BYTES: usize = 1024 * 1024;

/// Splits a Markdown body into logical top-level blocks without splitting inside fenced code blocks.
#[must_use]
pub fn split_markdown_blocks(md: &str) -> Vec<String> {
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

/// Returns the current Markdown for `block_index` (`0` = title, `1..=N` = body block).
#[must_use]
pub fn block_markdown_at(page: &PageRecord, block_index: u32) -> Option<String> {
    if block_index == 0 {
        return Some(page.title.clone());
    }
    let idx = block_index.checked_sub(1)? as usize;
    split_markdown_blocks(&page.body_md).into_iter().nth(idx)
}

/// If `expected` appears at exactly one 1-based body block index in `blocks`, returns that index.
#[must_use]
pub fn find_unique_block_index(blocks: &[String], expected: &str) -> Option<u32> {
    let mut found: Option<usize> = None;
    for (idx, block) in blocks.iter().enumerate() {
        if block == expected {
            if found.is_some() {
                return None;
            }
            found = Some(idx);
        }
    }
    found.and_then(|idx| u32::try_from(idx + 1).ok())
}

/// Applies a single surgical block operation to `page`, returning the 0/1-based cursor block index.
pub fn apply_block_op(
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
                let old_title = page.title.clone();
                let new_title = markdown.trim_start_matches('#').trim().to_owned();
                if let Some(first) = blocks.first_mut() {
                    if is_duplicate_h1(first, &old_title) {
                        *first = format!("# {new_title}");
                    }
                }
                page.title = new_title;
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

/// Deterministically merges an incoming `PageEvent` onto an existing local `PageRecord`.
///
/// - Full `upsert_page` (`edit == None`), explicit `PageEditMergeMode::Snapshot`, or legacy edits
///   with `merge_mode == None` and `expected_markdown == None` preserve existing last-write
///   snapshot semantics (`incoming_page`).
/// - Operation-aware surgical block edits (`Surgical` / `ForceSurgical`, or legacy frames with
///   `expected_markdown == Some(_)`) always apply onto `existing` without replacing unrelated
///   blocks:
///   - Concurrent `Append` / `InsertAfter` and edits to **different blocks** all survive cleanly.
///   - Concurrent edits to the **same block** never clobber the earlier edit: the earlier block
///     stays intact and the concurrent draft is deterministically inserted right after it so zero
///     text is lost and every device converges to the identical document.
///   - `Delete` only removes the exact target index when it still matches `expected_markdown`; it
///     never relocates to another block with duplicate text or deletes a block another device
///     already edited.
#[must_use]
pub fn merge_page_event(
    existing: Option<&PageRecord>,
    incoming_page: &PageRecord,
    edit: Option<&PageBlockEdit>,
) -> PageRecord {
    let Some(local) = existing else {
        return incoming_page.clone();
    };
    let Some(block_edit) = edit.filter(|e| e.page_id == incoming_page.page_id) else {
        return incoming_page.clone();
    };

    let effective_mode = block_edit.merge_mode.unwrap_or_else(|| {
        if block_edit.expected_markdown.is_some() {
            PageEditMergeMode::Surgical
        } else {
            PageEditMergeMode::Snapshot
        }
    });
    if effective_mode == PageEditMergeMode::Snapshot {
        return incoming_page.clone();
    }

    // Idempotent echo / already-applied snapshot.
    if local.title == incoming_page.title && local.body_md == incoming_page.body_md {
        return incoming_page.clone();
    }

    let mut merged = local.clone();
    merged.updated_by.clone_from(&incoming_page.updated_by);
    merged.updated_at = merged.updated_at.max(incoming_page.updated_at);
    merged.yjs_update_b64 = None;

    let mut blocks = split_markdown_blocks(&merged.body_md);
    let incoming_blocks = split_markdown_blocks(&incoming_page.body_md);
    let markdown = block_edit.markdown.trim();
    let expected = block_edit.expected_markdown.as_deref();

    match block_edit.op {
        PageBlockOp::Append => {
            if !markdown.is_empty() {
                blocks.push(markdown.to_owned());
            }
        }
        PageBlockOp::InsertAfter => {
            if !markdown.is_empty() {
                let target = expected
                    .and_then(|exp| {
                        resolve_merge_target(
                            &blocks,
                            &incoming_blocks,
                            PageBlockOp::InsertAfter,
                            block_edit.block_index,
                            exp,
                        )
                    })
                    .or(block_edit.block_index);
                let pos = target
                    .and_then(|b| b.checked_sub(1))
                    .map_or(blocks.len(), |i| (i as usize + 1).min(blocks.len()));
                blocks.insert(pos, markdown.to_owned());
            }
        }
        PageBlockOp::Replace => {
            merge_replace_block(
                &mut merged,
                &mut blocks,
                &incoming_blocks,
                block_edit,
                markdown,
                expected,
                effective_mode,
            );
        }
        PageBlockOp::Delete => {
            if let Some(resolved) = expected.and_then(|exp| {
                resolve_merge_target(
                    &blocks,
                    &incoming_blocks,
                    PageBlockOp::Delete,
                    block_edit.block_index,
                    exp,
                )
            }) {
                blocks.remove((resolved - 1) as usize);
            }
            // If another device already edited, removed, or ambiguously shifted this block, keep
            // their newer document intact instead of deleting a different paragraph.
        }
    }

    merged.body_md = blocks.join("\n\n");
    merged
}

fn merge_replace_block(
    merged: &mut PageRecord,
    blocks: &mut Vec<String>,
    incoming_blocks: &[String],
    block_edit: &PageBlockEdit,
    markdown: &str,
    expected: Option<&str>,
    effective_mode: PageEditMergeMode,
) {
    if block_edit.block_index == Some(0) {
        let new_title = markdown.trim_start_matches('#').trim();
        if new_title.is_empty() {
            return;
        }
        let title_matches = expected
            .map_or(effective_mode == PageEditMergeMode::ForceSurgical, |exp| {
                merged.title.trim() == exp.trim()
            });
        if title_matches {
            let old_title = merged.title.clone();
            if let Some(first) = blocks.first_mut() {
                if is_duplicate_h1(first, &old_title) {
                    *first = format!("# {new_title}");
                }
            }
            new_title.clone_into(&mut merged.title);
        } else if merged.title.trim() != new_title {
            // Same-title race: keep the earlier title and preserve the concurrent
            // title proposal right at the top of the body so no text is ever lost.
            let note = format!(
                "> [!NOTE] Concurrent title edit by {}: {}",
                block_edit.author.trim(),
                new_title
            );
            let insert_pos = usize::from(
                blocks
                    .first()
                    .is_some_and(|first| is_duplicate_h1(first, &merged.title)),
            );
            blocks.insert(insert_pos, note);
        }
    } else if !markdown.is_empty() {
        if let Some(resolved) = expected.and_then(|exp| {
            resolve_merge_target(
                blocks,
                incoming_blocks,
                PageBlockOp::Replace,
                block_edit.block_index,
                exp,
            )
        }) {
            let idx = (resolved - 1) as usize;
            markdown.clone_into(&mut blocks[idx]);
        } else {
            // Same-block race or unanchored force replace: preserve any existing block and
            // insert the concurrent draft right after the target position (unless identical).
            let target_idx = block_edit
                .block_index
                .and_then(|b| b.checked_sub(1))
                .map(|b| b as usize);
            let already_matches =
                target_idx.and_then(|i| blocks.get(i)).map(String::as_str) == Some(markdown);
            if !already_matches {
                let insert_pos = target_idx.map_or(blocks.len(), |i| (i + 1).min(blocks.len()));
                blocks.insert(insert_pos, markdown.to_owned());
            }
        }
    }
}

/// Resolves the sender's 1-based target index against `local_blocks` using the sender's own
/// snapshot (`incoming_blocks`) to distinguish a genuine shift from an in-place edit or ambiguous
/// duplicate text:
///
/// - When `local_blocks.len() == base_len` (no net insertion/deletion), ONLY the exact requested
///   index may match — so editing the first `X` of `[X, B, X]` to `Y` never relocates to block 3.
/// - When `local_blocks.len() != base_len` (a concurrent insert or delete shifted indices), only
///   two positions can correspond to the original block: `idx0` (change occurred after it, so its
///   preceding neighbor still matches `base_before`) or `idx0 + (local_len - base_len)` (change
///   occurred before it, so its following neighbor still matches `base_after`). If exactly one
///   candidate matches `expected` and its preserved neighbor, return it; if zero or both match
///   (ambiguous shift), return `None`.
fn resolve_merge_target(
    local_blocks: &[String],
    incoming_blocks: &[String],
    op: PageBlockOp,
    requested_index: Option<u32>,
    expected: &str,
) -> Option<u32> {
    let idx = requested_index.filter(|&b| b >= 1)?;
    let idx0 = (idx - 1) as usize;

    let (base_len, base_before, base_after) = match op {
        PageBlockOp::Replace => (
            incoming_blocks.len(),
            idx0.checked_sub(1)
                .and_then(|i| incoming_blocks.get(i))
                .map(String::as_str),
            incoming_blocks.get(idx0 + 1).map(String::as_str),
        ),
        PageBlockOp::Delete => (
            incoming_blocks.len() + 1,
            idx0.checked_sub(1)
                .and_then(|i| incoming_blocks.get(i))
                .map(String::as_str),
            incoming_blocks.get(idx0).map(String::as_str),
        ),
        PageBlockOp::InsertAfter => (
            incoming_blocks.len().saturating_sub(1),
            idx0.checked_sub(1)
                .and_then(|i| incoming_blocks.get(i))
                .map(String::as_str),
            incoming_blocks.get(idx0 + 2).map(String::as_str),
        ),
        PageBlockOp::Append => return None,
    };

    if local_blocks.len() == base_len {
        return (local_blocks.get(idx0).map(String::as_str) == Some(expected)).then_some(idx);
    }

    let delta = isize::try_from(local_blocks.len()).ok()? - isize::try_from(base_len).ok()?;
    let shifted0 = isize::try_from(idx0)
        .ok()
        .and_then(|i| i.checked_add(delta))
        .and_then(|s| usize::try_from(s).ok())
        .filter(|&s| s < local_blocks.len() && s != idx0);

    let mut matched: Option<usize> = None;

    // Candidate 1: concurrent insert/delete happened strictly AFTER `idx0` (preceding neighbor preserved).
    if local_blocks.get(idx0).map(String::as_str) == Some(expected) {
        let local_before = idx0
            .checked_sub(1)
            .and_then(|i| local_blocks.get(i))
            .map(String::as_str);
        if local_before == base_before {
            matched = Some(idx0);
        }
    }

    // Candidate 2: concurrent insert/delete happened strictly BEFORE `idx0` (following neighbor preserved).
    if let Some(s) = shifted0 {
        if local_blocks.get(s).map(String::as_str) == Some(expected) {
            let local_after = local_blocks.get(s + 1).map(String::as_str);
            if local_after == base_after {
                if matched.is_some() {
                    // Ambiguous repeated-text shift: refuse to guess.
                    return None;
                }
                matched = Some(s);
            }
        }
    }

    matched.and_then(|i| u32::try_from(i + 1).ok())
}

fn is_duplicate_h1(block: &str, title: &str) -> bool {
    let trimmed = block.trim();
    if trimmed.contains('\n') {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("# ") else {
        return false;
    };
    rest.trim().eq_ignore_ascii_case(title.trim())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_protocol::Timestamp;

    use super::*;

    fn sample_page(title: &str, body_md: &str) -> PageRecord {
        PageRecord {
            page_id: "page_1".to_owned(),
            channel_id: "launch".to_owned(),
            slug: None,
            title: title.to_owned(),
            body_md: body_md.to_owned(),
            yjs_update_b64: None,
            updated_by: "mia".to_owned(),
            tags: vec!["spec".to_owned()],
            updated_at: Timestamp::now(),
            deleted: false,
        }
    }

    #[test]
    fn split_preserves_fenced_code_with_blank_lines() {
        let md = "Intro\n\n```rust\nfn main() {\n\n    println!(\"hi\");\n}\n```\n\nOutro";
        let blocks = split_markdown_blocks(md);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0], "Intro");
        assert!(blocks[1].contains("fn main()") && blocks[1].contains("println!"));
        assert_eq!(blocks[2], "Outro");
    }

    #[test]
    fn merge_different_blocks_keeps_both_concurrent_edits() {
        let base = sample_page("Plan", "First\n\nSecond\n\nThird");

        // Device A edits block 1 against base.
        let mut page_a = base.clone();
        apply_block_op(&mut page_a, PageBlockOp::Replace, Some(1), "First (A)").unwrap();
        page_a.updated_by = "adam-mac".to_owned();
        let edit_a = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(1),
            markdown: "First (A)".to_owned(),
            author: "adam-mac".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("First".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        // Device B concurrently edits block 3 against the same base.
        let mut page_b = base.clone();
        apply_block_op(&mut page_b, PageBlockOp::Replace, Some(3), "Third (B)").unwrap();
        page_b.updated_by = "adam-phone".to_owned();
        let edit_b = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(3),
            markdown: "Third (B)".to_owned(),
            author: "adam-phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("Third".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        // Replay A then B -> both edits survive.
        let after_a = merge_page_event(Some(&base), &page_a, Some(&edit_a));
        let after_b = merge_page_event(Some(&after_a), &page_b, Some(&edit_b));
        assert_eq!(after_b.body_md, "First (A)\n\nSecond\n\nThird (B)");
    }

    #[test]
    fn merge_same_block_race_preserves_both_drafts_deterministically() {
        let base = sample_page("Plan", "First\n\nSecond\n\nThird");

        let mut page_a = base.clone();
        apply_block_op(&mut page_a, PageBlockOp::Replace, Some(2), "Second (Mac)").unwrap();
        page_a.updated_by = "mac".to_owned();
        let edit_a = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(2),
            markdown: "Second (Mac)".to_owned(),
            author: "mac".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("Second".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let mut page_b = base.clone();
        apply_block_op(&mut page_b, PageBlockOp::Replace, Some(2), "Second (Phone)").unwrap();
        page_b.updated_by = "phone".to_owned();
        let edit_b = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(2),
            markdown: "Second (Phone)".to_owned(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("Second".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let after_a = merge_page_event(Some(&base), &page_a, Some(&edit_a));
        let after_b = merge_page_event(Some(&after_a), &page_b, Some(&edit_b));
        assert_eq!(
            after_b.body_md,
            "First\n\nSecond (Mac)\n\nSecond (Phone)\n\nThird"
        );
    }

    #[test]
    fn merge_concurrent_delete_does_not_clobber_newer_edit() {
        let base = sample_page("Plan", "Alpha\n\nBeta");
        let mut edited = base.clone();
        apply_block_op(&mut edited, PageBlockOp::Replace, Some(2), "Beta updated").unwrap();

        let mut deleted = base.clone();
        apply_block_op(&mut deleted, PageBlockOp::Delete, Some(2), "").unwrap();
        let delete_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Delete,
            block_index: Some(2),
            markdown: String::new(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("Beta".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let merged = merge_page_event(Some(&edited), &deleted, Some(&delete_edit));
        assert_eq!(merged.body_md, "Alpha\n\nBeta updated");
    }

    #[test]
    fn merge_append_and_insert_preserve_concurrent_peer_edit_on_both_replicas() {
        let base = sample_page("Plan", "A\n\nB");

        // Peer edits A -> A (Peer) from base.
        let mut peer_page = base.clone();
        apply_block_op(&mut peer_page, PageBlockOp::Replace, Some(1), "A (Peer)").unwrap();
        peer_page.updated_by = "mac".to_owned();
        let peer_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(1),
            markdown: "A (Peer)".to_owned(),
            author: "mac".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("A".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        // Phone concurrently appends "New" from the same stale base (expected_markdown: None).
        let mut phone_append_page = base.clone();
        apply_block_op(&mut phone_append_page, PageBlockOp::Append, None, "New").unwrap();
        phone_append_page.updated_by = "phone".to_owned();
        let phone_append_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Append,
            block_index: Some(3),
            markdown: "New".to_owned(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: None,
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        // Replica 1: peer then phone.
        let r1 = merge_page_event(
            Some(&merge_page_event(Some(&base), &peer_page, Some(&peer_edit))),
            &phone_append_page,
            Some(&phone_append_edit),
        );
        // Replica 2: phone then peer.
        let r2 = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &phone_append_page,
                Some(&phone_append_edit),
            )),
            &peer_page,
            Some(&peer_edit),
        );
        assert_eq!(r1.body_md, "A (Peer)\n\nB\n\nNew");
        assert_eq!(r2.body_md, r1.body_md);

        // Also test Keep-both InsertAfter (ForceSurgical) against concurrent edit to block 1.
        let mut phone_insert_page = base.clone();
        apply_block_op(
            &mut phone_insert_page,
            PageBlockOp::InsertAfter,
            Some(2),
            "B (Phone)",
        )
        .unwrap();
        phone_insert_page.updated_by = "phone".to_owned();
        let phone_insert_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::InsertAfter,
            block_index: Some(2),
            markdown: "B (Phone)".to_owned(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("B".to_owned()),
            merge_mode: Some(PageEditMergeMode::ForceSurgical),
        };
        let i1 = merge_page_event(
            Some(&merge_page_event(Some(&base), &peer_page, Some(&peer_edit))),
            &phone_insert_page,
            Some(&phone_insert_edit),
        );
        let i2 = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &phone_insert_page,
                Some(&phone_insert_edit),
            )),
            &peer_page,
            Some(&peer_edit),
        );
        assert_eq!(i1.body_md, "A (Peer)\n\nB\n\nB (Phone)");
        assert_eq!(i2.body_md, i1.body_md);
    }

    #[test]
    fn merge_legacy_edit_without_mode_or_expected_preserves_snapshot_behavior() {
        let existing = sample_page("Plan", "A (New)");
        let legacy_incoming = sample_page("Plan", "Legacy full snapshot");
        let legacy_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Append,
            block_index: Some(1),
            markdown: "Legacy full snapshot".to_owned(),
            author: "legacy".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: None,
            merge_mode: None,
        };
        let merged = merge_page_event(Some(&existing), &legacy_incoming, Some(&legacy_edit));
        assert_eq!(merged.body_md, "Legacy full snapshot");
    }

    #[test]
    fn merge_delete_does_not_retarget_duplicate_block_after_first_copy_edited() {
        // Start [X, B, X]; remote edits first X -> Y; phone deletes original first X.
        let edited = sample_page("Plan", "Y\n\nB\n\nX");
        let phone_deleted = sample_page("Plan", "B\n\nX");
        let delete_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Delete,
            block_index: Some(1),
            markdown: String::new(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("X".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };
        let merged = merge_page_event(Some(&edited), &phone_deleted, Some(&delete_edit));
        assert_eq!(merged.body_md, "Y\n\nB\n\nX");
    }

    #[test]
    fn merge_concurrent_insert_and_replace_or_delete_converge_in_both_orders() {
        let base = sample_page("Plan", "A\n\nB");

        // Event 1: insert X after A (block 1) -> [A, X, B]
        let mut inserted_page = base.clone();
        apply_block_op(&mut inserted_page, PageBlockOp::InsertAfter, Some(1), "X").unwrap();
        let insert_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::InsertAfter,
            block_index: Some(1),
            markdown: "X".to_owned(),
            author: "mac".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("A".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        // Event 2a: replace block 2 (B -> Y) -> [A, Y]
        let mut replaced_page = base.clone();
        apply_block_op(&mut replaced_page, PageBlockOp::Replace, Some(2), "Y").unwrap();
        let replace_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Replace,
            block_index: Some(2),
            markdown: "Y".to_owned(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("B".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let ins_then_rep = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &inserted_page,
                Some(&insert_edit),
            )),
            &replaced_page,
            Some(&replace_edit),
        );
        let rep_then_ins = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &replaced_page,
                Some(&replace_edit),
            )),
            &inserted_page,
            Some(&insert_edit),
        );
        assert_eq!(ins_then_rep.body_md, "A\n\nX\n\nY");
        assert_eq!(rep_then_ins.body_md, "A\n\nX\n\nY");

        // Event 2b: delete block 2 (B) -> [A]
        let mut deleted_page = base.clone();
        apply_block_op(&mut deleted_page, PageBlockOp::Delete, Some(2), "").unwrap();
        let delete_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Delete,
            block_index: Some(2),
            markdown: String::new(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("B".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let ins_then_del = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &inserted_page,
                Some(&insert_edit),
            )),
            &deleted_page,
            Some(&delete_edit),
        );
        let del_then_ins = merge_page_event(
            Some(&merge_page_event(
                Some(&base),
                &deleted_page,
                Some(&delete_edit),
            )),
            &inserted_page,
            Some(&insert_edit),
        );
        assert_eq!(ins_then_del.body_md, "A\n\nX");
        assert_eq!(del_then_ins.body_md, "A\n\nX");
    }

    #[test]
    fn merge_repeated_text_shift_converges_when_unambiguous_and_rejects_ambiguous_delete() {
        // Unambiguous repeated text: [X, B, X]; insert P after first X + replace/delete second X.
        let base = sample_page("Plan", "X\n\nB\n\nX");
        let mut ins_page = base.clone();
        apply_block_op(&mut ins_page, PageBlockOp::InsertAfter, Some(1), "P").unwrap();
        let ins_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::InsertAfter,
            block_index: Some(1),
            markdown: "P".to_owned(),
            author: "mac".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("X".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let mut del_page = base.clone();
        apply_block_op(&mut del_page, PageBlockOp::Delete, Some(3), "").unwrap();
        let del_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Delete,
            block_index: Some(3),
            markdown: String::new(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("X".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };

        let order1 = merge_page_event(
            Some(&merge_page_event(Some(&base), &ins_page, Some(&ins_edit))),
            &del_page,
            Some(&del_edit),
        );
        let order2 = merge_page_event(
            Some(&merge_page_event(Some(&base), &del_page, Some(&del_edit))),
            &ins_page,
            Some(&ins_edit),
        );
        assert_eq!(order1.body_md, "X\n\nP\n\nB");
        assert_eq!(order2.body_md, "X\n\nP\n\nB");

        // Ambiguous repeated text: [X, X]; insert X after block 1 -> [X, X, X], concurrent delete
        // of block 2 has two equally valid neighbor-matching candidates -> refused, nothing deleted.
        let ambig_local = sample_page("Plan", "X\n\nX\n\nX");
        let ambig_del = sample_page("Plan", "X");
        let ambig_edit = PageBlockEdit {
            page_id: "page_1".to_owned(),
            op: PageBlockOp::Delete,
            block_index: Some(2),
            markdown: String::new(),
            author: "phone".to_owned(),
            color: "#2563EB".to_owned(),
            expected_markdown: Some("X".to_owned()),
            merge_mode: Some(PageEditMergeMode::Surgical),
        };
        let preserved = merge_page_event(Some(&ambig_local), &ambig_del, Some(&ambig_edit));
        assert_eq!(preserved.body_md, "X\n\nX\n\nX");
    }

    #[test]
    fn replacing_title_updates_duplicate_leading_h1() {
        let mut page = sample_page("Old Title", "# Old Title\n\nBody paragraph");
        apply_block_op(&mut page, PageBlockOp::Replace, Some(0), "New Title").unwrap();
        assert_eq!(page.title, "New Title");
        assert_eq!(page.body_md, "# New Title\n\nBody paragraph");
    }
}
