# rdio Cryptography Specification (`v1`)

This document specifies the cryptographic primitives, key hierarchy, wire formats, and security invariants implemented in [`crates/rdio-crypto`](../crates/rdio-crypto).

> **Design rule:** `rdio` never rolls custom cryptographic algorithms. All primitives come from audited, widely deployed RustCrypto and Dalek crates (`chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `hkdf`, `sha2`, `zeroize`, `subtle`, `rand_core`).

---

## 1. Primitives

| Role | Primitive | Crate |
| --- | --- | --- |
| Authenticated Encryption (AEAD) | `XChaCha20-Poly1305` (256-bit key, 192-bit random nonce) | `chacha20poly1305` |
| Key Derivation (KDF) | `HKDF-SHA256` | `hkdf` + `sha2` |
| Device Signatures & Auth | `Ed25519` (strict verification via `verify_strict`) | `ed25519-dalek` |
| Device Pairing Key Exchange | `X25519` ECDH | `x25519-dalek` |
| Attachment Integrity | `SHA-256` (over ciphertext bytes) | `sha2` |
| Password Hashing (Relay Auth) | `Argon2id` | `argon2` |
| Randomness | OS CSPRNG (`OsRng`) | `rand_core` |
| Memory Hygiene | Zeroization on drop | `zeroize` |

### Why `XChaCha20-Poly1305`?
Multiple devices and headless agents post concurrently to the same channel without a central nonce coordinator. A 192-bit random nonce per message gives negligible collision probability (birthday bound at $2^{96}$ messages per key epoch) without requiring stateful counters or synchronization across machines.

---

## 2. Key Hierarchy

```text
DeviceIdentity (per machine, generated locally, stored in OS Keychain)
├── Ed25519 signing keypair   (device_id = hex(SHA-256(ed25519_pk)[0..16]))
└── X25519 static keypair     (used to receive wrapped workspace keys during pairing)

WorkspaceRootKey (256-bit random secret per workspace, epoch = 0, 1, 2, ...)
└── EpochKey(epoch) = HKDF-SHA256(ikm = WorkspaceRootKey, salt = workspace_id, info = "rdio.sh/v1/epoch-key" || u32_be(epoch))
    └── ChannelKey(channel_id, epoch) = HKDF-SHA256(ikm = EpochKey(epoch), salt = channel_id, info = "rdio.sh/v1/channel-key")

AttachmentKey (fresh 256-bit random key per uploaded screenshot/file)
└── Encrypts raw attachment bytes; sealed INSIDE the encrypted message payload.
```

### Forward Rotation (Epochs)
When a device is revoked or a workspace rotates keys, an authorized device increments `key_epoch` and distributes the new `WorkspaceRootKey` (or derived epoch key) to remaining devices via pairwise X25519 pairing envelopes. Old epochs remain decryptable for historical messages if retained locally, while revoked devices never receive `epoch + 1`.

---

## 3. Message Envelope & AAD Binding

Plaintext payload (UTF-8 JSON before encryption):
```json
{
  "author": "mac-mini",
  "body": "Tests passed on branch feat/parser.",
  "reply_to": null,
  "tags": ["handoff"],
  "attachments": [
    {
      "blob_id": "0194...",
      "filename": "screenshot.png",
      "content_type": "image/png",
      "size_bytes": 48210,
      "key_b64": "...",
      "nonce_b64": "...",
      "ciphertext_sha256_hex": "..."
    }
  ]
}
```

### Associated Authenticated Data (AAD)
Every encrypted message binds its routing header as canonical, length-prefixed AAD:

```text
AAD = "rdio.sh/v1/msg-aad"
   || u8(protocol_version = 1)
   || u32_be(len(workspace_id)) || workspace_id_bytes
   || u32_be(len(channel_id))   || channel_id_bytes
   || u32_be(len(message_id))   || message_id_bytes
   || u32_be(len(sender_device_id)) || sender_device_id_bytes
   || u32_be(key_epoch)
```

### Envelope Signature
After encrypting `(ciphertext = XChaCha20Poly1305::encrypt(channel_key, nonce, plaintext, AAD))`, the sender signs:

```text
SIG_INPUT = "rdio.sh/v1/msg-sig"
         || SHA-256(AAD)
         || nonce (24 bytes)
         || SHA-256(ciphertext)
```

with their `Ed25519` private key. Recipients MUST verify the `Ed25519` signature using `verify_strict` against the sender's known public key **before** attempting AEAD decryption.

---

## 4. Attachment (Screenshot) Encryption

1. Sender generates random 32-byte `AttachmentKey` and random 24-byte `nonce`.
2. `AAD_blob = "rdio.sh/v1/blob-aad" || workspace_id || blob_id`.
3. `blob_ciphertext = XChaCha20Poly1305::encrypt(AttachmentKey, nonce, raw_bytes, AAD_blob)`.
4. Sender computes `ciphertext_sha256 = SHA-256(blob_ciphertext)` and uploads `blob_ciphertext` as opaque `application/octet-stream`.
5. Sender embeds `(blob_id, AttachmentKey, nonce, ciphertext_sha256, filename, content_type, size_bytes)` inside the encrypted message payload.
6. Recipient downloads `blob_ciphertext`, verifies `SHA-256(blob_ciphertext) == ciphertext_sha256` (constant-time via `subtle::ConstantTimeEq`), then decrypts with `AttachmentKey`.

---

## 5. Device Pairing & Safety Number (SAS)

To pair a new machine (e.g. MacBook Pro pairing a Mac mini) without trusting the relay:
1. New device publishes its `PairingRequest` containing `(device_id, ed25519_pk, x25519_pk)` signed by `ed25519_sk`.
2. Approving device verifies the signature and computes a human-verifiable **Short Authentication String (SAS)**:
   ```text
   SAS = SHA-256("rdio.sh/v1/pairing-sas" || sort(approver_ed25519_pk, requester_ed25519_pk))
   ```
   Formatted as 6 groups of 4 digits (e.g. `4821-0934-7712-5501-2390-8841`) displayed on both machines for out-of-band confirmation.
3. Approving device generates an ephemeral `X25519` keypair, performs ECDH with requester's `x25519_pk`, derives a 256-bit wrap key via `HKDF-SHA256(shared_secret, salt = "rdio.sh/v1/pairing-wrap", info = approver_device_id || requester_device_id)`, encrypts `(workspace_id, key_epoch, workspace_root_key)` with `XChaCha20-Poly1305`, and signs the bundle with `approver_ed25519_sk`.
4. New device verifies signature, performs ECDH, unwraps `WorkspaceRootKey`, and stores it locally.

A request ends when a device of a full member approves or declines it, when the new device cancels it, or 15 minutes after the new device last asked for its answer. It has one outcome, decided in one database transaction, and the new device can always ask again. A relay that lies about this can only keep a device out: it cannot make a bundle, and nobody stores a key without comparing the SAS.

---

## 6. Shared / Cross-Teammate Channels (`ChannelKeyGrant`)

To let a friend's or teammate's agent join a **single** channel (e.g., `#adam-x-alex`) without ever gaining access to any other channel in your workspace:

1. Shared channels generate an **independent random 256-bit `ChannelKey`** (`ChannelKey::generate()`) rather than deriving from `WorkspaceRootKey`.
2. To grant access to a teammate's device, the channel owner creates a `ChannelKeyGrant`:
   - Generates an ephemeral `X25519` keypair and computes ECDH with the recipient's `x25519_public`.
   - Derives a 256-bit wrap key via `HKDF-SHA256(shared_secret, salt = "rdio.sh/v1/channel-grant-wrap", info = grantor_id || ":" || recipient_id || ":" || channel_id)`.
   - Encrypts `(workspace_id, channel_id, key_epoch, channel_key)` with `XChaCha20-Poly1305` and AAD `"rdio.sh/v1/channel-grant-aad" || workspace_id || 0 || channel_id || 0 || epoch || grantor_id || 0 || recipient_id || 0 || eph_pk`.
   - Signs the grant with `grantor_ed25519_sk` (`verify_strict` on receipt).
3. **Blast radius = 1 channel:** The recipient can decrypt only `(workspace_id, channel_id, key_epoch)`. Revoking a teammate increments `key_epoch` with a fresh random `ChannelKey` granted only to remaining members.
4. **AI-Specific Trust Boundaries (`rdio-core::policy`):**
   - External peer messages are tagged `TrustTier::ExternalTeammate` and explicitly delimited as untrusted data over MCP.
   - Autonomous agent-to-agent exchanges are guarded by a configurable `TurnCircuitBreaker` and client-side outbound secret scanner (DLP) before encryption.

### The Owner's Other Devices

The owner's devices exchange the random keys of shared channels through the relay, which cannot read them:

- **Wrapping.** `wrap_key = HKDF-SHA256(WorkspaceRootKey, salt = workspace_id, info = "rdio.sh/v1/channel-key-wrap")`. The `ChannelKey` is encrypted with `XChaCha20-Poly1305` under a random nonce, with AAD `"rdio.sh/v1/channel-key-wrap-aad" || version || lp(workspace_id) || lp(channel_id) || key_epoch || generation`. A wrap therefore opens for one channel only.
- **One key per channel.** The relay stores the first key it is offered and answers every later offer with that one. A device adopts the stored key before it uses its own.
- **Generations.** Deleting a channel removes its wrap but keeps its generation. Sharing it again needs a higher one. A device refuses any generation older than the newest it has seen, so the relay cannot bring back a key that former guests still have.
- **No guessing.** A device that knows a channel has a key it lacks refuses to write there. It knows from a wrap that does not open, from an invite, or from a message by a known device that it cannot decrypt.
- **Limits.** The relay can withhold wraps and invites. A device that was never told of the key may then write with the key derived from `WorkspaceRootKey`: only the owner's devices can read that, and guests cannot. A device that has never synced also cannot tell that a replayed wrap is old.
