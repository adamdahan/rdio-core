//! Offline Ed25519 release signing keygen, `latest.json` manifest signing, and verification CLI.
//!
//! Follows `docs/RELEASE-UPDATER-POLICY.md`:
//! - Private keys are written with `0600` permissions on Unix and never passed via CLI argv.
//! - Every signed manifest enforces valid `SemVer`, `1..=MAX_MANIFEST_TTL_DAYS` expiry window,
//!   HTTPS artifact URLs, safe platform-appropriate filenames, and exact streamed SHA-256 + size.
//! - Signed manifests are immediately self-verified with strict Ed25519 before being written.

use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use clap::Subcommand;
use rdio_core::{
    hash_installer_file, validate_artifact_filename, validate_manifest_freshness,
    validate_update_url, DEFAULT_MANIFEST_TTL_DAYS, MAX_MANIFEST_BYTES, MAX_MANIFEST_TTL_DAYS,
};
use rdio_crypto::{
    decode_release_pubkey, generate_release_signing_key, parse_semver, release_key_fingerprint,
    sign_update_manifest, verify_update_manifest_with_keys, ReleaseSigningKey,
    SignedUpdateManifest, UpdateManifest, UpdatePlatformArtifact,
};
use rdio_protocol::Timestamp;

/// Environment variable fallback for supplying a 32-byte base64 Ed25519 release signing seed.
pub(crate) const ENV_RELEASE_SIGNING_KEY_B64: &str = "RDIO_RELEASE_SIGNING_KEY_B64";

const ALLOWED_PLATFORMS: &[&str] = &[
    "macos-universal",
    "macos-aarch64",
    "macos-x86_64",
    "windows-x86_64",
    "linux-x86_64",
];

#[derive(Subcommand, Debug)]
pub(crate) enum ReleaseCommand {
    /// Generate a fresh offline Ed25519 release signing keypair (writes a new 0600 private seed file; refuses to overwrite an existing file).
    Keygen {
        /// Output path for the base64-encoded 32-byte private signing seed (0600 permissions).
        #[arg(long)]
        out: PathBuf,
    },
    /// Build, Ed25519-sign, and self-verify a desktop `latest.json` update manifest.
    SignManifest {
        /// `SemVer` release version (e.g. `0.1.1` or `0.2.0`).
        #[arg(long)]
        version: String,
        /// Path to the base64-encoded 32-byte Ed25519 private signing seed file (or set `RDIO_RELEASE_SIGNING_KEY_B64`).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Human-readable release notes shown in the desktop update banner and Settings.
        #[arg(long, default_value = "")]
        notes: String,
        /// Optional path to a UTF-8 file containing release notes (overrides `--notes`).
        #[arg(long)]
        notes_file: Option<PathBuf>,
        /// Manifest expiry window in days (default 30, maximum 45 per RELEASE-UPDATER-POLICY.md).
        #[arg(long, default_value_t = DEFAULT_MANIFEST_TTL_DAYS)]
        ttl_days: i64,
        /// Repeatable artifact spec: `<platform>=<local_file_path>=<https_download_url>`.
        #[arg(long = "artifact", required = true)]
        artifacts: Vec<String>,
        /// Output path for the signed `latest.json` manifest.
        #[arg(long, default_value = "latest.json")]
        out: PathBuf,
    },
    /// Verify a signed `latest.json` manifest against one or two pinned base64 Ed25519 public keys.
    VerifyManifest {
        /// Path to the signed `latest.json` manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Active pinned Ed25519 release public key (standard base64).
        #[arg(long)]
        pubkey_b64: String,
        /// Optional backup pinned Ed25519 release public key (standard base64).
        #[arg(long)]
        backup_pubkey_b64: Option<String>,
    },
}

pub(crate) fn run(action: ReleaseCommand) -> anyhow::Result<()> {
    match action {
        ReleaseCommand::Keygen { out } => cmd_keygen(&out),
        ReleaseCommand::SignManifest {
            version,
            key_file,
            notes,
            notes_file,
            ttl_days,
            artifacts,
            out,
        } => {
            let resolved_notes = match notes_file {
                Some(path) => fs::read_to_string(&path)
                    .with_context(|| format!("failed to read --notes-file {}", path.display()))?,
                None => notes,
            };
            cmd_sign_manifest(
                &version,
                key_file.as_deref(),
                &resolved_notes,
                ttl_days,
                &artifacts,
                &out,
            )
        }
        ReleaseCommand::VerifyManifest {
            manifest,
            pubkey_b64,
            backup_pubkey_b64,
        } => cmd_verify_manifest(&manifest, &pubkey_b64, backup_pubkey_b64.as_deref()),
    }
}

fn write_secret_file(path: &Path, contents: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create key file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn validate_release_https_url(url: &str) -> anyhow::Result<()> {
    let parsed = validate_update_url(url)?;
    if parsed.scheme() != "https" {
        bail!("release manifest download URLs must use https:// (refusing non-HTTPS URL '{url}')");
    }
    Ok(())
}

fn load_signing_key(key_file: Option<&Path>) -> anyhow::Result<ReleaseSigningKey> {
    let raw_b64 = if let Some(path) = key_file {
        fs::read_to_string(path)
            .with_context(|| format!("failed to read signing key file {}", path.display()))?
    } else {
        std::env::var(ENV_RELEASE_SIGNING_KEY_B64).with_context(|| {
            format!(
                "missing signing key: pass --key-file <path> or set {ENV_RELEASE_SIGNING_KEY_B64}"
            )
        })?
    };
    let mut decoded = B64
        .decode(raw_b64.trim())
        .context("signing key must be standard base64-encoded 32-byte Ed25519 seed")?;
    if decoded.len() != 32 {
        decoded.fill(0);
        bail!(
            "signing key must decode to exactly 32 bytes (got {})",
            decoded.len()
        );
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&decoded);
    decoded.fill(0);
    let key = ReleaseSigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

fn parse_artifact_spec(raw: &str) -> anyhow::Result<(String, PathBuf, String)> {
    let mut parts = raw.splitn(3, '=');
    let platform = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --artifact '{raw}': expected <platform>=<local_file>=<https_url>"
            )
        })?;
    let local_path = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --artifact '{raw}': expected <platform>=<local_file>=<https_url>"
            )
        })?;
    let url = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --artifact '{raw}': expected <platform>=<local_file>=<https_url>"
            )
        })?;
    if !ALLOWED_PLATFORMS.contains(&platform) {
        bail!(
            "unsupported platform '{platform}' (expected one of: {})",
            ALLOWED_PLATFORMS.join(", ")
        );
    }
    Ok((
        platform.to_owned(),
        PathBuf::from(local_path),
        url.to_owned(),
    ))
}

fn cmd_keygen(out: &Path) -> anyhow::Result<()> {
    let sk = generate_release_signing_key();
    let mut seed = sk.to_bytes();
    let seed_b64 = B64.encode(seed);
    seed.fill(0);

    write_secret_file(out, &seed_b64)?;

    let pub_bytes = sk.verifying_key().to_bytes();
    let pub_b64 = B64.encode(pub_bytes);
    let key_id = release_key_fingerprint(&pub_bytes);

    println!("Generated offline Ed25519 release signing keypair:");
    println!("  key_id:           {key_id}");
    println!("  public_key_b64:   {pub_b64}");
    println!("  private_key_file: {} (mode 0600)", out.display());
    println!();
    println!("Policy reminder (docs/RELEASE-UPDATER-POLICY.md):");
    println!("  - Store the active private key in your password manager and the backup key");
    println!("    separately (e.g. encrypted offline USB or safe). Never commit private keys.");
    println!("  - Pin only public_key_b64 in crates/rdio-core/src/updater.rs.");
    Ok(())
}

fn build_signed_manifest(
    version: &str,
    signing_key: &ReleaseSigningKey,
    notes: &str,
    ttl_days: i64,
    artifact_specs: &[String],
    now: Timestamp,
) -> anyhow::Result<SignedUpdateManifest> {
    let normalized_version = version.trim().strip_prefix('v').unwrap_or(version.trim());
    let _ = parse_semver(normalized_version)
        .with_context(|| format!("invalid SemVer --version '{version}'"))?;

    if !(1..=MAX_MANIFEST_TTL_DAYS).contains(&ttl_days) {
        bail!("--ttl-days must be between 1 and {MAX_MANIFEST_TTL_DAYS} (got {ttl_days})");
    }
    if artifact_specs.is_empty() {
        bail!("at least one --artifact <platform>=<local_file>=<https_url> is required");
    }

    let mut platforms = BTreeMap::new();
    for spec in artifact_specs {
        let (platform, local_path, url) = parse_artifact_spec(spec)?;
        if platforms.contains_key(&platform) {
            bail!("duplicate --artifact entry for platform '{platform}'");
        }
        validate_release_https_url(&url)
            .with_context(|| format!("invalid download URL for '{platform}': {url}"))?;
        let filename = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid installer filename: {}", local_path.display()))?
            .to_owned();
        validate_artifact_filename(&platform, &filename)
            .with_context(|| format!("invalid filename '{filename}' for platform '{platform}'"))?;
        let (sha256_hex, size_bytes) = hash_installer_file(&local_path)
            .with_context(|| format!("failed to hash installer {}", local_path.display()))?;
        platforms.insert(
            platform,
            UpdatePlatformArtifact {
                url,
                sha256_hex,
                size_bytes,
                filename,
            },
        );
    }

    let expires_at = now.add_secs(ttl_days.saturating_mul(86_400));
    let manifest = UpdateManifest {
        version: normalized_version.to_owned(),
        published_at: now.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        notes: notes.trim().to_owned(),
        platforms,
    };

    let signed = sign_update_manifest(manifest, signing_key);
    let vk = signing_key.verifying_key();
    verify_update_manifest_with_keys(&signed, &[vk])
        .context("self-verification of freshly signed manifest failed")?;
    validate_manifest_freshness(&signed.manifest, now)
        .context("freshness check of freshly signed manifest failed")?;
    Ok(signed)
}

fn cmd_sign_manifest(
    version: &str,
    key_file: Option<&Path>,
    notes: &str,
    ttl_days: i64,
    artifact_specs: &[String],
    out: &Path,
) -> anyhow::Result<()> {
    let sk = load_signing_key(key_file)?;
    let signed = build_signed_manifest(
        version,
        &sk,
        notes,
        ttl_days,
        artifact_specs,
        Timestamp::now(),
    )?;
    let json = format!("{}\n", serde_json::to_string_pretty(&signed)?);
    if json.len() > MAX_MANIFEST_BYTES {
        bail!(
            "signed manifest is {} bytes, exceeding client MAX_MANIFEST_BYTES ({MAX_MANIFEST_BYTES} bytes) — shorten --notes",
            json.len()
        );
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out, json)
        .with_context(|| format!("failed to write signed manifest to {}", out.display()))?;

    println!("Signed & verified desktop update manifest:");
    println!("  output:     {}", out.display());
    println!("  version:    {}", signed.manifest.version);
    println!("  key_id:     {}", signed.key_id);
    println!("  expires_at: {}", signed.manifest.expires_at);
    for (plat, art) in &signed.manifest.platforms {
        println!(
            "  artifact[{plat}]: {} ({} bytes, sha256 {})",
            art.filename, art.size_bytes, art.sha256_hex
        );
    }
    Ok(())
}

fn cmd_verify_manifest(
    manifest_path: &Path,
    pubkey_b64: &str,
    backup_pubkey_b64: Option<&str>,
) -> anyhow::Result<()> {
    let raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("failed to read manifest {}", manifest_path.display()))?;
    if raw.len() > MAX_MANIFEST_BYTES {
        bail!(
            "manifest is {} bytes, exceeding client MAX_MANIFEST_BYTES ({MAX_MANIFEST_BYTES} bytes)",
            raw.len()
        );
    }
    let signed: SignedUpdateManifest =
        serde_json::from_str(&raw).context("failed to parse SignedUpdateManifest JSON")?;

    let mut keys = vec![decode_release_pubkey(pubkey_b64).context("invalid --pubkey-b64")?];
    if let Some(backup) = backup_pubkey_b64 {
        keys.push(decode_release_pubkey(backup).context("invalid --backup-pubkey-b64")?);
    }

    let matched = verify_update_manifest_with_keys(&signed, &keys)
        .context("Ed25519 manifest signature verification failed")?;
    validate_manifest_freshness(&signed.manifest, Timestamp::now())
        .context("manifest freshness / expiry check failed")?;
    if signed.manifest.platforms.is_empty() {
        bail!("manifest contains zero platform artifacts");
    }
    for (plat, art) in &signed.manifest.platforms {
        validate_release_https_url(&art.url)
            .with_context(|| format!("invalid artifact URL for '{plat}': {}", art.url))?;
        validate_artifact_filename(plat, &art.filename)
            .with_context(|| format!("invalid artifact filename for '{plat}': {}", art.filename))?;
        if art.size_bytes == 0 {
            bail!("artifact '{plat}' has zero size_bytes");
        }
    }

    println!("VERIFIED manifest {}:", manifest_path.display());
    println!(
        "  key_id:     {} (matched {})",
        signed.key_id,
        release_key_fingerprint(&matched.to_bytes())
    );
    println!("  version:    {}", signed.manifest.version);
    println!("  published:  {}", signed.manifest.published_at);
    println!("  expires_at: {}", signed.manifest.expires_at);
    println!("  platforms:  {}", signed.manifest.platforms.len());
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("rdio-release-test-{nanos}-{name}"))
    }

    #[test]
    fn keygen_sign_and_verify_manifest_round_trip_and_tamper_rejection() {
        let active_key_path = temp_path("active.key");
        let backup_key_path = temp_path("backup.key");
        let dmg_path = temp_path("rdio_0.2.0_universal.dmg");
        let manifest_path = temp_path("latest.json");

        cmd_keygen(&active_key_path).unwrap();
        // Always refuses to overwrite an existing key file (no --force clobber).
        assert!(cmd_keygen(&active_key_path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&active_key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        cmd_keygen(&backup_key_path).unwrap();

        let active_sk = load_signing_key(Some(&active_key_path)).unwrap();
        let backup_sk = load_signing_key(Some(&backup_key_path)).unwrap();
        let active_pub_b64 = B64.encode(active_sk.verifying_key().to_bytes());
        let backup_pub_b64 = B64.encode(backup_sk.verifying_key().to_bytes());

        fs::write(&dmg_path, b"notarized-universal-dmg-payload-bytes").unwrap();
        let spec = format!(
            "macos-universal={}=https://downloads.rdio.sh/v0.2.0/rdio_0.2.0_universal.dmg",
            dmg_path.display()
        );

        // Rejects TTL > MAX_MANIFEST_TTL_DAYS.
        assert!(cmd_sign_manifest(
            "0.2.0",
            Some(&active_key_path),
            "notes",
            46,
            std::slice::from_ref(&spec),
            &manifest_path,
        )
        .is_err());

        // Rejects insecure HTTP download URLs — including loopback http://127.0.0.1!
        for bad_url in [
            "http://downloads.rdio.sh/v0.2.0/rdio_0.2.0_universal.dmg",
            "http://127.0.0.1:8080/rdio_0.2.0_universal.dmg",
        ] {
            let bad_spec = format!("macos-universal={}={bad_url}", dmg_path.display());
            assert!(
                cmd_sign_manifest(
                    "0.2.0",
                    Some(&active_key_path),
                    "notes",
                    30,
                    &[bad_spec],
                    &manifest_path,
                )
                .is_err(),
                "expected non-HTTPS URL to be rejected: {bad_url}"
            );
        }

        // Rejects oversized notes that push latest.json past client MAX_MANIFEST_BYTES (256 KiB).
        let huge_notes = "x".repeat(MAX_MANIFEST_BYTES);
        assert!(cmd_sign_manifest(
            "0.2.0",
            Some(&active_key_path),
            &huge_notes,
            30,
            std::slice::from_ref(&spec),
            &manifest_path,
        )
        .is_err());

        // Sign with active key and verify against [active, backup] and against [backup, active].
        cmd_sign_manifest(
            "v0.2.0",
            Some(&active_key_path),
            "Signed desktop update test",
            30,
            &[spec],
            &manifest_path,
        )
        .unwrap();
        cmd_verify_manifest(&manifest_path, &active_pub_b64, Some(&backup_pub_b64)).unwrap();

        // Wrong single pubkey fails closed.
        assert!(cmd_verify_manifest(&manifest_path, &backup_pub_b64, None).is_err());

        // Tampering any field in latest.json fails closed.
        let tampered = fs::read_to_string(&manifest_path)
            .unwrap()
            .replace("0.2.0", "0.2.1");
        fs::write(&manifest_path, tampered).unwrap();
        assert!(
            cmd_verify_manifest(&manifest_path, &active_pub_b64, Some(&backup_pub_b64)).is_err()
        );

        let _ = fs::remove_file(active_key_path);
        let _ = fs::remove_file(backup_key_path);
        let _ = fs::remove_file(dmg_path);
        let _ = fs::remove_file(manifest_path);
    }
}
