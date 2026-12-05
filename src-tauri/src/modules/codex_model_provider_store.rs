//! AES-256-GCM encrypted store for `codex_model_providers.json`.
//!
//! Custom model provider configs hold upstream API keys (`apiKeys[].apiKey`).
//! Files are stored as AES-256-GCM `SecureAccountEnvelope` payloads (`0600`, no `.bak`).
//! Legacy plaintext JSON arrays remain readable and are transparently upgraded on load.

use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

use crate::modules::{atomic_write, logger, secure_account_storage};

pub(crate) const CODEX_MODEL_PROVIDERS_FILE: &str = "codex_model_providers.json";
const CODEX_MODEL_PROVIDERS_KIND: &str = "codex-model-providers";

pub(crate) fn store_path_in_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(CODEX_MODEL_PROVIDERS_FILE)
}

/// Read `codex_model_providers.json` for frontend commands, transparently upgrading
/// legacy plaintext JSON or overdue-rotation ciphertext envelopes on disk.
pub(crate) fn load_codex_model_providers_json_in_dir(data_dir: &Path) -> Result<String, String> {
    let path = store_path_in_dir(data_dir);
    if !path.exists() {
        return Ok("[]".to_string());
    }
    let content = fs::read_to_string(&path)
        .map_err(|error| format!("Failed to read codex model providers: {error}"))?;
    let (decoded, _was_encrypted, needs_rewrite) =
        secure_account_storage::decode_raw_json_at(data_dir, &content)?;
    if needs_rewrite {
        if let Err(err) = save_codex_model_providers_json_in_dir(data_dir, &decoded) {
            logger::log_warn(&format!(
                "[CodexModelProviders] failed to upgrade legacy store on read: {}",
                err
            ));
        }
    }
    Ok(decoded)
}

/// Validate JSON and persist `codex_model_providers.json` encrypted at rest (`0600`, no `.bak`).
pub(crate) fn save_codex_model_providers_json_in_dir(
    data_dir: &Path,
    data: &str,
) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|error| error.to_string())?;
    let sealed =
        secure_account_storage::serialize_raw_json_at(data_dir, CODEX_MODEL_PROVIDERS_KIND, data)?;
    atomic_write::write_secret_string_atomic(&store_path_in_dir(data_dir), &sealed)
}

/// Serialize a JSON `Value` and persist `codex_model_providers.json` encrypted at rest.
pub(crate) fn save_codex_model_providers_value_in_dir(
    data_dir: &Path,
    value: &Value,
) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|error| error.to_string())?;
    let sealed =
        secure_account_storage::serialize_value_at(data_dir, CODEX_MODEL_PROVIDERS_KIND, value)?;
    atomic_write::write_secret_string_atomic(&store_path_in_dir(data_dir), &sealed)
}

/// Read-only decoder that never creates a missing vault key or mutates disk state.
pub(crate) fn read_codex_model_providers_readonly_in_dir<T: DeserializeOwned>(
    data_dir: &Path,
) -> Result<Option<T>, String> {
    let path = store_path_in_dir(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let key_path = secure_account_storage::local_vault_key_path(data_dir);
    secure_account_storage::read_account_file_readonly(&path, &key_path).map(Some)
}

/// Size-bounded read-only decoder for `codex_model_providers.json`.
pub(crate) fn read_codex_model_providers_readonly_bounded_in_dir<T: DeserializeOwned>(
    data_dir: &Path,
    max_bytes: u64,
) -> Result<Option<T>, String> {
    let path = store_path_in_dir(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let len = fs::metadata(&path)
        .map_err(|error| format!("Failed to stat codex model providers: {error}"))?
        .len();
    if len > max_bytes {
        return Err("codex model providers store exceeds size limit".to_string());
    }
    let (value, _) = secure_account_storage::read_value_with_migration_hint_at(data_dir, &path)?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_encrypts_at_rest_removes_bak_and_sets_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = store_path_in_dir(dir.path());
        let bak_path = dir.path().join("codex_model_providers.json.bak");
        fs::write(&bak_path, r#"[{"apiKey":"stale-bak"}]"#).expect("write stale bak");

        let payload = serde_json::json!([{
            "id": "prov-1",
            "name": "Custom",
            "baseUrl": "https://api.example.com/v1",
            "apiKeys": [{
                "id": "k-1",
                "name": "primary",
                "apiKey": "sk-secret-provider-key-98765"
            }]
        }])
        .to_string();

        save_codex_model_providers_json_in_dir(dir.path(), &payload).expect("save encrypted");

        assert!(!bak_path.exists(), "stale .bak file must be removed");
        let raw_on_disk = fs::read_to_string(&path).expect("read raw file");
        assert!(
            !raw_on_disk.contains("sk-secret-provider-key-98765"),
            "API key must not appear in plaintext on disk"
        );
        let envelope: Value = serde_json::from_str(&raw_on_disk).expect("parse envelope");
        assert_eq!(envelope["kind"], CODEX_MODEL_PROVIDERS_KIND);
        assert_eq!(envelope["algorithm"], "AES-256-GCM");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "providers store must have 0600 mode");
        }

        let loaded = load_codex_model_providers_json_in_dir(dir.path()).expect("load back");
        let loaded_val: Value = serde_json::from_str(&loaded).expect("parse loaded json");
        assert_eq!(
            loaded_val[0]["apiKeys"][0]["apiKey"],
            "sk-secret-provider-key-98765"
        );
    }

    #[test]
    fn load_migrates_legacy_plaintext_and_deletes_bak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = store_path_in_dir(dir.path());
        let bak_path = dir.path().join("codex_model_providers.json.bak");
        let legacy = r#"[{"id":"p1","baseUrl":"https://legacy.example/v1","apiKeys":[{"id":"k1","name":"n","apiKey":"sk-legacy-123"}]}]"#;
        fs::write(&path, legacy).expect("write legacy plaintext");
        fs::write(&bak_path, legacy).expect("write legacy bak");

        let loaded = load_codex_model_providers_json_in_dir(dir.path()).expect("migrate on load");
        assert_eq!(loaded, legacy);
        assert!(!bak_path.exists(), "migration must delete legacy .bak");

        let raw_after = fs::read_to_string(&path).expect("read migrated file");
        assert!(
            !raw_after.contains("sk-legacy-123"),
            "migrated store on disk must no longer contain plaintext key"
        );
        let envelope: Value = serde_json::from_str(&raw_after).expect("parse migrated envelope");
        assert_eq!(envelope["algorithm"], "AES-256-GCM");

        let readonly: Value = read_codex_model_providers_readonly_in_dir(dir.path())
            .expect("readonly read")
            .expect("some value");
        assert_eq!(readonly[0]["apiKeys"][0]["apiKey"], "sk-legacy-123");
    }

    #[test]
    fn readonly_bounded_rejects_oversized_and_save_rejects_invalid_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let valid = r#"[{"id":"p1","apiKeys":[{"id":"k1","apiKey":"sk-ok"}]}]"#;
        save_codex_model_providers_json_in_dir(dir.path(), valid).expect("save valid");

        assert!(save_codex_model_providers_json_in_dir(dir.path(), "{not-json").is_err());
        let still_valid = load_codex_model_providers_json_in_dir(dir.path()).expect("still readable");
        assert_eq!(still_valid, valid);

        assert!(read_codex_model_providers_readonly_bounded_in_dir::<Value>(dir.path(), 10).is_err());
        let within_budget: Value =
            read_codex_model_providers_readonly_bounded_in_dir(dir.path(), 64 * 1024)
                .expect("within budget")
                .expect("some");
        assert_eq!(within_budget[0]["apiKeys"][0]["apiKey"], "sk-ok");
    }
}
