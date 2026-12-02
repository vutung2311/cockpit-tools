use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

const OAUTH_PENDING_DIR: &str = "oauth_pending";

#[cfg(unix)]
fn set_dir_private(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_private(_dir: &Path) {}

fn pending_dir_path() -> Result<PathBuf, String> {
    let data_dir = crate::modules::account::get_data_dir()?;
    let dir = data_dir.join(OAUTH_PENDING_DIR);
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| format!("创建 OAuth pending 目录失败: {}", e))?;
    }
    set_dir_private(&dir);
    Ok(dir)
}

fn validate_pending_file_name(file_name: &str) -> Result<&str, String> {
    let normalized = file_name.trim();
    if normalized.is_empty() {
        return Err("OAuth pending 文件名不能为空".to_string());
    }
    let mut components = Path::new(normalized).components();
    let is_single_file =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if !is_single_file || normalized.contains('/') || normalized.contains('\\') {
        return Err("OAuth pending 文件名非法".to_string());
    }
    Ok(normalized)
}

fn pending_file_path(file_name: &str) -> Result<PathBuf, String> {
    Ok(pending_dir_path()?.join(validate_pending_file_name(file_name)?))
}

pub fn load<T>(file_name: &str) -> Result<Option<T>, String>
where
    T: DeserializeOwned,
{
    let path = pending_file_path(file_name)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("读取 OAuth pending 文件失败({}): {}", path.display(), e))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    match serde_json::from_str::<T>(&raw) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(error) => {
            match crate::modules::atomic_write::quarantine_file(&path, "invalid-json") {
                Ok(Some(backup_path)) => crate::modules::logger::log_warn(&format!(
                    "OAuth pending 文件解析失败，已隔离并忽略: path={}, backup={}, error={}",
                    path.display(),
                    backup_path.display(),
                    error
                )),
                Ok(None) => crate::modules::logger::log_warn(&format!(
                    "OAuth pending 文件解析失败，文件已不存在，忽略: path={}, error={}",
                    path.display(),
                    error
                )),
                Err(backup_error) => crate::modules::logger::log_warn(&format!(
                    "OAuth pending 文件解析失败，隔离失败，忽略: path={}, parse_error={}, backup_error={}",
                    path.display(),
                    error,
                    backup_error
                )),
            }
            Ok(None)
        }
    }
}

fn save_to_dir<T>(dir: &Path, file_name: &str, value: &T) -> Result<(), String>
where
    T: Serialize,
{
    let path = dir.join(validate_pending_file_name(file_name)?);
    let content = serde_json::to_string_pretty(value)
        .map_err(|e| format!("序列化 OAuth pending 失败: {}", e))?;
    crate::modules::atomic_write::write_secret_string_atomic(&path, &content)
        .map_err(|e| format!("保存 OAuth pending 文件失败({}): {}", path.display(), e))
}

pub fn save<T>(file_name: &str, value: &T) -> Result<(), String>
where
    T: Serialize,
{
    let dir = pending_dir_path()?;
    save_to_dir(&dir, file_name, value)
}

pub fn clear(file_name: &str) -> Result<(), String> {
    let path = pending_file_path(file_name)?;
    if !path.exists() {
        return Ok(());
    }
    fs::remove_file(&path)
        .map_err(|e| format!("删除 OAuth pending 文件失败({}): {}", path.display(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_empty_file_names() {
        for invalid in ["", "   ", ".", "..", "../secret.json", "a/b.json", r"a\b.json"] {
            assert!(
                validate_pending_file_name(invalid).is_err(),
                "expected rejection for {invalid:?}"
            );
        }
        assert_eq!(
            validate_pending_file_name("kiro_oauth_pending.json").unwrap(),
            "kiro_oauth_pending.json"
        );
    }

    #[test]
    fn save_writes_secret_file_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let payload = serde_json::json!({ "state_token": "secret" });
        save_to_dir(dir.path(), "pending.json", &payload).unwrap();
        let saved = dir.path().join("pending.json");
        assert!(saved.exists());
        assert!(!dir.path().join("pending.json.bak").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
