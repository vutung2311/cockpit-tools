//! Encrypted storage helpers for `codex_local_access.json`.
//!
//! Protects API keys, member API keys, and gateway configuration at rest using
//! the per-data-dir AES-256-GCM vault key while remaining backward-compatible
//! with legacy plaintext files until rewritten.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::modules::{atomic_write, secure_account_storage};

const CODEX_LOCAL_ACCESS_KIND: &str = "codex-local-access";
pub(crate) const COLLECTION_READONLY_MAX_BYTES: u64 = 4 * 1024 * 1024;

fn key_root(path: &Path) -> Result<&Path, String> {
    path.parent()
        .ok_or_else(|| format!("无效的本地接入配置路径: {}", path.display()))
}

/// Decodes raw disk text from `codex_local_access.json` (either an encrypted
/// `SecureAccountEnvelope` or legacy plaintext JSON) without creating a vault key.
pub(crate) fn decode_collection_raw(path: &Path, raw: &str) -> Result<(String, bool, bool), String> {
    secure_account_storage::decode_raw_json_at(key_root(path)?, raw)
}

/// Decodes raw disk bytes from `codex_local_access.json` without creating a vault key.
pub(crate) fn decode_collection_bytes(
    path: &Path,
    bytes: &[u8],
) -> Result<(String, bool, bool), String> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|error| format!("本地接入配置不是有效的 UTF-8 文本({}): {}", path.display(), error))?;
    decode_collection_raw(path, raw)
}

/// Validates JSON syntax and seals `json_text` as an AES-256-GCM envelope using
/// the vault key located beside `path`.
pub(crate) fn seal_collection_json(path: &Path, json_text: &str) -> Result<String, String> {
    secure_account_storage::serialize_raw_json_at(
        key_root(path)?,
        CODEX_LOCAL_ACCESS_KIND,
        json_text,
    )
}

/// Reads and decrypts `codex_local_access.json` if it exists.
pub(crate) fn read_collection_json_optional(path: &Path) -> Result<Option<String>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "读取本地接入配置失败({}): {}",
                path.display(),
                error
            ))
        }
    };
    let (decoded, _, _) = decode_collection_raw(path, &raw)?;
    Ok(Some(decoded))
}

/// Strictly read-only bounded reader for `codex_local_access.json`.
///
/// Caps both the on-disk envelope byte length and the decoded JSON payload length
/// and never creates `.cockpit-tools.vault.key`.
pub(crate) fn read_collection_json_readonly_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "只读打开本地接入配置失败({}): {}",
                path.display(),
                error
            ))
        }
    };

    // Account for base64 expansion and envelope framing around `max_bytes` plaintext.
    let wire_limit = max_bytes.saturating_mul(2).saturating_add(4096);
    let mut raw_bytes = Vec::new();
    file.take(wire_limit.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|error| format!("只读读取本地接入配置失败({}): {}", path.display(), error))?;
    if raw_bytes.len() as u64 > wire_limit {
        return Err(format!(
            "本地接入配置体积超过限制({} bytes): {}",
            wire_limit,
            path.display()
        ));
    }

    let (decoded, _, _) = decode_collection_bytes(path, &raw_bytes)?;
    if decoded.len() as u64 > max_bytes {
        return Err(format!(
            "解密后的本地接入配置体积超过限制({} bytes): {}",
            max_bytes,
            path.display()
        ));
    }
    Ok(Some(decoded))
}

/// Atomically reads, decrypts, updates, re-encrypts, and writes `codex_local_access.json`
/// with `0600` permissions on Unix and no `.bak` file.
pub(crate) fn update_collection_json_encrypted<F>(
    path: &Path,
    build_content: F,
) -> Result<(), String>
where
    F: FnOnce(Option<&str>) -> Result<String, String>,
{
    atomic_write::update_secret_string_atomic(path, |current| {
        let decoded = match current {
            Some(raw) => Some(decode_collection_raw(path, raw)?.0),
            None => None,
        };
        let next_json = build_content(decoded.as_deref())?;
        seal_collection_json(path, &next_json)
    })
}

/// Atomically seals and replaces `codex_local_access.json` only if raw on-disk
/// bytes still match `expected_hash`.
pub(crate) fn cas_write_collection_json_encrypted<F>(
    path: &Path,
    expected_hash: [u8; 32],
    build_content: F,
) -> Result<bool, String>
where
    F: FnOnce() -> Result<String, String>,
{
    atomic_write::write_secret_string_atomic_if_hash_matches(path, expected_hash, || {
        let next_json = build_content()?;
        seal_collection_json(path, &next_json)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::account_file_crypto::KEY_FILE;
    use sha2::{Digest, Sha256};

    #[test]
    fn encrypted_roundtrip_hides_api_keys_enforces_0600_and_removes_bak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("codex_local_access.json");
        let bak_path = dir.path().join("codex_local_access.json.bak");
        std::fs::write(&bak_path, "stale-plaintext-bak").expect("write stale bak");

        let payload = serde_json::json!({
            "apiKeys": [
                { "id": "key-1", "key": "sk-local-access-secret-1234", "name": "default" }
            ],
            "accounts": []
        });
        let payload_text = serde_json::to_string_pretty(&payload).expect("serialize");

        update_collection_json_encrypted(&path, |current| {
            assert!(current.is_none());
            Ok(payload_text.clone())
        })
        .expect("encrypted write");

        assert!(!bak_path.exists(), "stale .bak file must be removed");
        let on_disk = std::fs::read_to_string(&path).expect("read raw");
        assert!(
            !on_disk.contains("sk-local-access-secret-1234"),
            "plaintext API key must never appear on disk"
        );
        assert!(
            on_disk.contains("AES-256-GCM"),
            "envelope header must be written on disk"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded_opt = read_collection_json_optional(&path)
            .expect("read optional")
            .expect("present");
        let loaded_bounded = read_collection_json_readonly_bounded(&path, COLLECTION_READONLY_MAX_BYTES)
            .expect("read bounded")
            .expect("present");
        assert_eq!(loaded_opt, payload_text);
        assert_eq!(loaded_bounded, payload_text);
    }

    #[test]
    fn readonly_reads_legacy_plaintext_without_creating_key_then_cas_upgrades() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("codex_local_access.json");
        let key_path = dir.path().join(KEY_FILE);
        let legacy = serde_json::json!({
            "apiKeys": [{ "id": "k1", "key": "sk-legacy-secret-9999" }]
        });
        let legacy_text = serde_json::to_string_pretty(&legacy).expect("serialize legacy");
        std::fs::write(&path, &legacy_text).expect("write legacy");

        let read_back = read_collection_json_readonly_bounded(&path, COLLECTION_READONLY_MAX_BYTES)
            .expect("readonly legacy read")
            .expect("present");
        assert_eq!(read_back, legacy_text);
        assert!(
            !key_path.exists(),
            "readonly read of legacy plaintext must not create vault key"
        );

        let disk_hash: [u8; 32] = Sha256::digest(legacy_text.as_bytes()).into();
        let upgraded = cas_write_collection_json_encrypted(&path, disk_hash, || Ok(read_back.clone()))
            .expect("cas upgrade");
        assert!(upgraded);
        assert!(key_path.exists(), "write upgrade initializes vault key");

        let raw_after = std::fs::read_to_string(&path).expect("read upgraded raw");
        assert!(!raw_after.contains("sk-legacy-secret-9999"));
        let decoded_after = read_collection_json_readonly_bounded(&path, COLLECTION_READONLY_MAX_BYTES)
            .expect("read upgraded")
            .expect("present");
        assert_eq!(decoded_after, legacy_text);
    }

    #[test]
    fn fails_closed_on_tampered_envelope_or_missing_vault_key_without_key_creation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("codex_local_access.json");
        let key_path = dir.path().join(KEY_FILE);
        update_collection_json_encrypted(&path, |_| {
            Ok(r#"{"apiKeys":[{"key":"sk-fail-closed-7777"}]}"#.to_string())
        })
        .expect("seed");

        // Tamper ciphertext while leaving envelope valid JSON.
        let mut env: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("raw")).expect("json");
        env["ciphertext"] = serde_json::Value::String("AAAA".to_string());
        std::fs::write(&path, serde_json::to_string(&env).expect("tampered")).expect("write");
        assert!(read_collection_json_readonly_bounded(&path, COLLECTION_READONLY_MAX_BYTES).is_err());

        // Missing vault key must fail closed and must not synthesize a new key file.
        std::fs::remove_file(&key_path).expect("remove vault key");
        assert!(read_collection_json_readonly_bounded(&path, COLLECTION_READONLY_MAX_BYTES).is_err());
        assert!(!key_path.exists());
    }

    #[test]
    fn readonly_bounded_rejects_oversized_wire_and_decoded_payloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("codex_local_access.json");
        let big_secret = "a".repeat(2048);
        let json_text = format!(r#"{{"note":"{}"}}"#, big_secret);
        update_collection_json_encrypted(&path, |_| Ok(json_text.clone())).expect("write big");

        // Small limit triggers decoded/wire size failure.
        assert!(read_collection_json_readonly_bounded(&path, 512).is_err());
        // Exact sufficient limit succeeds.
        assert_eq!(
            read_collection_json_readonly_bounded(&path, json_text.len() as u64)
                .expect("exact limit")
                .as_deref(),
            Some(json_text.as_str())
        );
    }
}
