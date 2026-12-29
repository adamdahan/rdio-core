use std::process::Command;

use rdio_protocol::{DecryptedMessage, MessageKind};

use crate::gmail_wakeup::GmailWakeupConfig;

/// Zero-polling local wakeup target triggered immediately when a decrypted message arrives.
#[derive(Clone, Debug)]
pub enum WakeupTarget {
    Tmux {
        session: String,
    },
    HeadlessClaude {
        cwd: Option<String>,
    },
    /// Runs a local shell command with decrypted message fields passed safely via `RDIO_*` env vars.
    Command {
        command: String,
    },
    /// Sends an async HTTP POST JSON webhook to a local bot/agent gateway.
    Webhook {
        url: String,
    },
    /// Sends a zero-plaintext `RDIO_WAKE` email via authenticated Gmail SMTP (e.g. for `ChatGPT` Dots).
    Gmail(Box<GmailWakeupConfig>),
}

/// Decides whether an incoming decrypted message should wake the local agent (prevents echo loops).
pub fn should_wake(msg: &DecryptedMessage, local_nick: &str, only_mentions: bool) -> bool {
    if matches!(
        msg.payload.kind,
        MessageKind::Status
            | MessageKind::TaskEvent
            | MessageKind::PageEvent
            | MessageKind::GrantEvent
    ) {
        return false;
    }
    let author = msg.payload.author.trim();
    if author.is_empty() || author.eq_ignore_ascii_case(local_nick) {
        return false;
    }
    if !only_mentions || msg.payload.kind == MessageKind::PrioritySteer {
        return true;
    }
    let lower = msg.payload.body.to_lowercase();
    let needle = format!("@{}", local_nick.to_lowercase());
    lower.contains(&needle) || lower.contains("@all") || lower.contains("@everyone")
}

/// Dispatches a local wakeup without shell interpolation of untrusted message text.
pub fn trigger_wakeup(
    target: &WakeupTarget,
    msg: &DecryptedMessage,
    local_nick: &str,
) -> Result<(), String> {
    let safe_body = msg.payload.body.replace(['\r', '\n'], " ");
    let safe_author = msg.payload.author.replace(['\r', '\n'], " ");
    let safe_channel = msg.channel_id.replace(['\r', '\n'], "");
    let prompt = format!(
        "[rdio #{safe_channel}] <{safe_author}>: {safe_body} -- reply as '{local_nick}' via rdio MCP"
    );

    match target {
        WakeupTarget::Tmux { session } => {
            let status = Command::new("tmux")
                .args(["send-keys", "-t", session, "-l", &prompt])
                .status()
                .map_err(|e| format!("tmux send-keys failed: {e}"))?;
            if !status.success() {
                return Err(format!("tmux exited with {status}"));
            }
            let enter = Command::new("tmux")
                .args(["send-keys", "-t", session, "Enter"])
                .status()
                .map_err(|e| format!("tmux Enter failed: {e}"))?;
            if !enter.success() {
                return Err(format!("tmux Enter exited with {enter}"));
            }
            Ok(())
        }
        WakeupTarget::HeadlessClaude { cwd } => {
            let mut cmd = Command::new("claude");
            cmd.args(["-p", &prompt]);
            if let Some(dir) = cwd {
                cmd.current_dir(dir);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("spawn claude failed: {e}"))?;
            if !status.success() {
                return Err(format!("claude exited with {status}"));
            }
            Ok(())
        }
        WakeupTarget::Command { command } => {
            let is_priority = msg.payload.kind == MessageKind::PrioritySteer;
            let status = Command::new("/bin/sh")
                .args(["-c", command])
                .env("RDIO_CHANNEL", &msg.channel_id)
                .env("RDIO_AUTHOR", &msg.payload.author)
                .env("RDIO_BODY", &msg.payload.body)
                .env("RDIO_SEQ_ID", msg.seq_id.to_string())
                .env("RDIO_MESSAGE_ID", &msg.message_id)
                .env("RDIO_NICK", local_nick)
                .env("RDIO_PRIORITY", if is_priority { "1" } else { "0" })
                .status()
                .map_err(|e| format!("spawn on-message command failed: {e}"))?;
            if !status.success() {
                return Err(format!("on-message command exited with {status}"));
            }
            Ok(())
        }
        WakeupTarget::Webhook { url } => {
            let url = url.clone();
            let payload = serde_json::json!({
                "channel": msg.channel_id,
                "author": msg.payload.author,
                "body": msg.payload.body,
                "seq_id": msg.seq_id,
                "message_id": msg.message_id,
                "priority": msg.payload.kind == MessageKind::PrioritySteer,
                "nick": local_nick,
                "created_at": msg.created_at,
            });
            tokio::spawn(async move {
                let client = reqwest::Client::new();
                let _ = client.post(url).json(&payload).send().await;
            });
            Ok(())
        }
        WakeupTarget::Gmail(_) => Err(
            "Gmail wakeup target must be dispatched via GmailWakeDispatcher for SQLite deduplication and retries"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use rdio_protocol::PlaintextMessagePayload;
    use rdio_protocol::Timestamp;

    use super::*;

    fn mk_msg(author: &str, body: &str, kind: MessageKind) -> DecryptedMessage {
        let mut payload = PlaintextMessagePayload::chat(author, body);
        payload.kind = kind;
        DecryptedMessage {
            seq_id: 1,
            workspace_id: "ws-1".into(),
            channel_id: "homebase".into(),
            message_id: "m-1".into(),
            sender_device_id: "dev-1".into(),
            key_epoch: 0,
            created_at: Timestamp::now(),
            payload,
        }
    }

    #[test]
    fn should_wake_handles_all_mentions_priority_and_status() {
        let all_msg = mk_msg("adam", "@all Hello?", MessageKind::Chat);
        assert!(should_wake(&all_msg, "grokbot", true));
        assert!(should_wake(&all_msg, "jeeves", true));

        let targeted = mk_msg("adam", "@grokbot check logs", MessageKind::Chat);
        assert!(should_wake(&targeted, "grokbot", true));
        assert!(!should_wake(&targeted, "jeeves", true));
        assert!(should_wake(&targeted, "jeeves", false));

        let urgent = mk_msg("adam", "stop deploy now", MessageKind::PrioritySteer);
        assert!(should_wake(&urgent, "jeeves", true));

        let status = mk_msg("grokbot", "grokbot · working", MessageKind::Status);
        assert!(!should_wake(&status, "jeeves", false));

        let self_msg = mk_msg("grokbot", "@all hello", MessageKind::Chat);
        assert!(!should_wake(&self_msg, "grokbot", false));
    }
}
