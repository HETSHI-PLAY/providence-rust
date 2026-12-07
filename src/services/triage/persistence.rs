use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use laravel::crypt::{Cipher, Encrypter};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use super::models::now_ms;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const SECRET_PREFIX: &str = "enc:v1:";

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

pub fn read_json_safe<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_bytes_atomic(path: &Path, bytes: &[u8], mode_0600: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        if mode_0600 {
            let _ = set_unix_mode(parent, 0o700);
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("data"),
        std::process::id(),
        now_ms(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes)?;
    if mode_0600 {
        set_unix_mode(&tmp_path, 0o600)?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn write_json_atomic<T: Serialize>(path: &Path, data: &T) -> std::io::Result<()> {
    let mut json = serde_json::to_string_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    json.push('\n');
    write_bytes_atomic(path, json.as_bytes(), false)
}

pub fn write_json_atomic_secure<T: Serialize>(path: &Path, data: &T) -> std::io::Result<()> {
    let mut json = serde_json::to_string_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    json.push('\n');
    write_bytes_atomic(path, json.as_bytes(), true)
}

#[derive(Clone)]
pub struct SecretCipher {
    encrypter: Encrypter,
}

impl SecretCipher {
    pub fn load_or_init(data_dir: &Path) -> std::io::Result<Self> {
        if let Ok(app_key) = std::env::var("APP_KEY") {
            let trimmed = app_key.trim();
            if !trimmed.is_empty() {
                if let Ok(enc) = Encrypter::new(trimmed.as_bytes(), Cipher::Aes256Gcm) {
                    return Ok(Self { encrypter: enc });
                }
                let digest = Sha256::digest(trimmed.as_bytes());
                if let Ok(enc) = Encrypter::new(&digest[..], Cipher::Aes256Gcm) {
                    return Ok(Self { encrypter: enc });
                }
            }
        }

        let key_path = data_dir.join(".providence_config.key");
        if let Ok(existing) = fs::read_to_string(&key_path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty()
                && let Ok(enc) = Encrypter::new(trimmed.as_bytes(), Cipher::Aes256Gcm)
            {
                let _ = set_unix_mode(&key_path, 0o600);
                return Ok(Self { encrypter: enc });
            }
        }

        let generated = Encrypter::generate_key(Cipher::Aes256Gcm);
        write_bytes_atomic(&key_path, format!("{generated}\n").as_bytes(), true)?;
        let encrypter = Encrypter::new(generated.as_bytes(), Cipher::Aes256Gcm)
            .map_err(|e| std::io::Error::other(format!("Key cipher error: {e}")))?;
        Ok(Self { encrypter })
    }

    pub fn encrypt_secret(&self, plain: &str) -> Result<String, String> {
        if plain.is_empty() || plain.starts_with(SECRET_PREFIX) {
            return Ok(plain.to_owned());
        }
        let encrypted = self
            .encrypter
            .encrypt_string(plain)
            .map_err(|e| format!("Gagal mengenkripsi kredensial: {e}"))?;
        Ok(format!("{SECRET_PREFIX}{encrypted}"))
    }

    pub fn decrypt_secret(&self, stored: &str) -> String {
        if let Some(ciphertext) = stored.strip_prefix(SECRET_PREFIX) {
            match self.encrypter.decrypt_string(ciphertext) {
                Ok(plain) => plain,
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to decrypt persisted config secret");
                    String::new()
                }
            }
        } else {
            stored.to_owned()
        }
    }
}

pub fn trim_seen_ids(vec: &mut Vec<String>, max: usize) {
    if vec.len() > max {
        let drop_count = vec.len() - max;
        vec.drain(0..drop_count);
    }
}
