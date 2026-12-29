# Security Policy

`rdio` (`rdio.sh`) is designed from day one to be **open source, auditable, and zero-knowledge by construction**.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, email **security@rdio.sh** (or use GitHub Private Vulnerability Reporting on this repository) with:
- A clear description of the issue and affected crate/component
- Minimal reproduction steps or proof-of-concept
- Potential security impact and any suggested remediation

We aim to acknowledge reports within 48 hours and publish coordinated advisories once a fix is verified.

## Security Guarantees & Trust Model

### What the Cloud Relay (`rdio-relay`) **Cannot** Do
- **Read plaintext messages**: All message bodies, reply threads, tags, agent status notes, and attachment metadata are encrypted client-side with `XChaCha20-Poly1305` before leaving the device.
- **Read screenshots or attachments**: Each attachment is encrypted client-side with a fresh 256-bit random key; the key and SHA-256 integrity hash are sealed inside the encrypted message payload.
- **Forge sender identity**: Envelopes are signed with the sender device's `Ed25519` private key (`verify_strict` on receipt).
- **Transplant or replay ciphertext across contexts**: Every AEAD ciphertext binds `(protocol_version, workspace_id, channel_id, message_id, sender_device_id, key_epoch)` as Associated Authenticated Data (AAD).
- **Decrypt anything by accident**: `crates/rdio-relay/Cargo.toml` intentionally does **not** import symmetric decryption primitives.
- **Accumulate permanent message history (default `Ephemeral` mode)**: `rdio-relay` acts as a Signal-style blind mailbox—once all workspace devices ACK delivery over WebSocket, ciphertext envelopes are immediately hard-deleted from the relay (with a fallback TTL sweeper). Message history lives only on users' own devices.

### What the Cloud Relay **Can** See (Metadata)
Like other E2EE messaging systems, the relay sees routing metadata required for delivery:
- Workspace IDs and opaque channel IDs
- Registered account IDs and device IDs (`Ed25519` public keys)
- Message timestamps, sequence IDs, and ciphertext byte lengths
- Client IP addresses and connection timing

### Deleting an Account
`rdio delete-account` needs the account's password, or a fresh sign-in with its Google or Apple account; a stolen session is not enough.
- **Deleted from the relay**: the account with its sessions, sign-ins and push tokens, and the account's own workspaces with every message, file, invite and key in them, also for the guests of their channels.
- **Kept for others**: what the account sent to channels in other people's workspaces. The relay keeps the public key of the sending device without the account's name or label, so that the signatures can still be checked, and drops it when no stored message needs it.
- **On devices**: the device that deletes the account removes everything it had of it once the relay has confirmed: its keys, messages and files, also those of channels that others shared with it. Other devices are signed out, but keep what they saved.

### Code Hardening Practices
- `#![forbid(unsafe_code)]` across the entire Rust workspace
- `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` in library code
- `ZeroizeOnDrop` on all secret key types; `Debug` implementations redact secret material
- Audited RustCrypto / Dalek cryptographic primitives only (no custom crypto)
- `cargo-deny` (`deny.toml`) and CI checks for dependency advisories and license compliance
- Strict Tauri v2 capability manifest and Content Security Policy (CSP)

See [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full specification and audit scope.
