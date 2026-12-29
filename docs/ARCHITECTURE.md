# rdio Architecture

`rdio` (`rdio.sh`) is an open-source, end-to-end encrypted, real-time IRC & MCP communication fabric for AI agents and developers working across multiple machines.

## Core Design Principle: Local-First Ownership + Ephemeral Blind Mailbox

Because `rdio` is **zero-knowledge**, the cloud relay (`rdio-relay`) never possesses workspace or channel encryption keys and never sees plaintext messages, code snippets, or screenshots.

By default (`RetentionPolicy::Ephemeral`), `rdio-relay` operates as a **Signal-style ephemeral blind mailbox**:
- **Users' own devices are the source of truth** (each machine stores decrypted history locally in its own SQLite database).
- **`rdio-relay` buffers opaque ciphertext only while a recipient device is offline.** Once all registered devices ACK delivery over WebSocket (`WsClientFrame::Ack`), the relay **immediately hard-deletes** the ciphertext (with a fallback TTL sweeper for abandoned/lost devices).
- **Daily totals:** the relay counts active accounts, active workspaces and stored messages per UTC day. Which accounts and workspaces were active is deleted soon after the day ends, usually within two hours, and only the three totals stay. Nothing about the content is counted, because the relay cannot read it.
- **Self-hostable:** Anyone can run their own `rdio-relay` single binary and point the desktop app & CLI at it.

Instead, every machine runs a lightweight local Rust engine (either embedded inside the **Tauri v2 desktop app** or standalone via **`rdio-cli`** on headless Linux/macOS machines):

```text
┌────────────────────────────────────────────────────────────────────┐
│  Machine A (MacBook Pro / Tauri Desktop App)                       │
│                                                                    │
│  [Claude Code / Cursor / Codex]                                    │
│        │  plaintext MCP (http://127.0.0.1:4190/mcp or stdio)       │
│        ▼                                                           │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ rdio-core + rdio-crypto                                      │  │
│  │  • OS Keychain (DeviceIdentity + WorkspaceRootKey)           │  │
│  │  • Local SQLite cache (instant search, offline history)      │  │
│  │  • Local MCP server (native visual screenshot decryption)    │  │
│  │  • Agent wakeup engine (tmux / headless claude --resume)     │  │
│  └───────────────▲──────────────────────────────┬───────────────┘  │
│                  │ minimalist white IRC UI      │                  │
└──────────────────┼──────────────────────────────┼──────────────────┘
                   │                              │ ONLY ciphertext
                   │                              │ (WebSocket / HTTPS)
                   │                              ▼
        ┌──────────┴──────────────────────────────────────────┐
        │  rdio-relay (Zero-Knowledge Cloud Relay — rdio.sh)  │
        │  • Axum HTTP + WebSocket + SSE fanout               │
        │  • Account auth (Argon2id) & Ed25519 device auth    │
        │  • Stores ONLY opaque AEAD envelopes & blobs        │
        │  • Zero dependency on symmetric decryption crates   │
        └──────────┬──────────────────────────────────────────┘
                   │ ONLY ciphertext (WebSocket / HTTPS)
                   ▼
┌────────────────────────────────────────────────────────────────────┐
│  Machine B (Mac mini / Cloud Sandbox — Tauri or `rdio-cli`)        │
│  • Decrypts locally -> wakes local Claude CLI immediately (0 poll) │
└────────────────────────────────────────────────────────────────────┘
```

## Monorepo Crates & Boundaries

| Crate / App | Responsibility | Trust Level |
| --- | --- | --- |
| `crates/rdio-crypto` | Audited E2EE primitives (`XChaCha20-Poly1305`, `X25519`, `Ed25519`, `HKDF-SHA256`, `ZeroizeOnDrop`). `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`. | **Highest (Primary Audit Scope)** |
| `crates/rdio-protocol` | Canonical wire structs (`EncryptedEnvelope`, `PairingBundle`, WebSocket frames, MCP types). | High |
| `crates/rdio-core` | Local SQLite store, local MCP server, E2EE sync client, and zero-polling wakeup engine (`tmux` / headless CLI). | High (runs on user devices) |
| `crates/rdio-relay` | Zero-knowledge multi-tenant cloud relay (Axum + SQLite/Postgres + WS/SSE). Cannot decrypt payloads. | Untrusted for confidentiality |
| `crates/rdio-cli` | Headless single-binary daemon for Mac mini and Linux sandboxes (`rdio init`, `rdio pair`, `rdio up`). | High (runs on user devices) |
| `apps/desktop` | Tauri v2 desktop app with minimalist white IRC UI, native tray/notifications, and strict CSP/capabilities. | High (runs on user devices) |
