use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use laravel::console::{Console, command};

use crate::services::auth_store::{hash_password, is_valid_password_hash, validate_password};

/// Inisialisasi atau perbarui konfigurasi `.env` Providence secara aman (APP_KEY, LAN/DHCP, PostgreSQL, & Admin).
#[command("providence:setup", visible_alias = "setup")]
pub async fn setup(
    /// Lokasi berkas .env target.
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
    /// Lokasi template .env.example jika .env belum ada.
    #[arg(long, default_value = ".env.example")]
    example: PathBuf,
    /// Port HTTP server (default: 9999).
    #[arg(long)]
    port: Option<u16>,
    /// Username admin awal.
    #[arg(long)]
    admin_user: Option<String>,
    /// Baca password admin awal dari stdin lalu simpan sebagai scrypt ADMIN_PASSWORD_HASH.
    #[arg(long)]
    admin_password_stdin: bool,
    /// Image Docker PostgreSQL/pgrust untuk variabel POSTGRES_IMAGE.
    #[arg(long)]
    postgres_image: Option<String>,
    /// Jalankan tanpa prompt interaktif.
    #[arg(short = 'y', long)]
    non_interactive: bool,
    /// Paksa buat ulang APP_KEY baru walaupun sudah terisi.
    #[arg(long)]
    force_app_key: bool,
    /// Lewati pembuatan PGPASSWORD acak jika volume database lama sudah ada.
    #[arg(long)]
    skip_pg_password: bool,
    console: &mut Console,
) -> u8 {
    let raw_content = match load_initial_dotenv(&env_file, &example) {
        Ok(content) => content,
        Err(err) => {
            console.error(format!("Gagal membaca konfigurasi env: {err}"));
            return 1;
        }
    };

    let mut lines: Vec<String> = raw_content.lines().map(str::to_owned).collect();
    let mut summary: Vec<[&'static str; 2]> = Vec::new();

    let existing_app_key = get_env_value(&lines, "APP_KEY").unwrap_or_default();
    if existing_app_key.is_empty() || force_app_key {
        match generate_base64_app_key() {
            Ok(key) => {
                set_env_value(&mut lines, "APP_KEY", &key);
                summary.push(["APP_KEY", "dibuat baru (32-byte AES-256-GCM)"]);
            }
            Err(err) => {
                console.error(format!("Gagal membuat APP_KEY acak: {err}"));
                return 1;
            }
        }
    } else {
        summary.push(["APP_KEY", "dipertahankan"]);
    }

    let current_port = get_env_value(&lines, "PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "9999".to_owned());
    let chosen_port = if let Some(p) = port {
        p.to_string()
    } else if !non_interactive {
        match console.ask("Port server HTTP").default(&current_port).await {
            Ok(ans) => match ans.trim().parse::<u16>() {
                Ok(p) if p > 0 => p.to_string(),
                _ => {
                    console.error(format!("Port tidak valid: {}", ans.trim()));
                    return 1;
                }
            },
            Err(err) => {
                console.error(format!("Input dibatalkan: {err}"));
                return 1;
            }
        }
    } else {
        current_port
    };

    set_env_value(&mut lines, "HOST", "0.0.0.0");
    set_env_value(&mut lines, "PORT", &chosen_port);
    if get_env_value(&lines, "COOKIE_SECURE")
        .unwrap_or_default()
        .is_empty()
    {
        set_env_value(&mut lines, "COOKIE_SECURE", "auto");
    }
    if get_env_value(&lines, "APP_URL").is_none() {
        set_env_value(&mut lines, "APP_URL", "");
    }
    summary.push(["HOST / PORT", "0.0.0.0 (LAN/DHCP ready)"]);

    let current_user = get_env_value(&lines, "ADMIN_USERNAME")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin".to_owned());
    let chosen_user = if let Some(ref u) = admin_user {
        u.trim().to_owned()
    } else if !non_interactive {
        match console.ask("Username admin awal").default(&current_user).await {
            Ok(ans) => ans.trim().to_owned(),
            Err(err) => {
                console.error(format!("Input dibatalkan: {err}"));
                return 1;
            }
        }
    } else {
        current_user
    };
    if chosen_user.is_empty() {
        console.error("ADMIN_USERNAME tidak boleh kosong.");
        return 1;
    }
    set_env_value(&mut lines, "ADMIN_USERNAME", &chosen_user);

    let existing_hash = get_env_value(&lines, "ADMIN_PASSWORD_HASH").unwrap_or_default();
    if admin_password_stdin {
        let mut buf = String::new();
        if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
            console.error(format!("Gagal membaca password dari stdin: {err}"));
            return 1;
        }
        let plain = buf.trim_end_matches(['\r', '\n']);
        if let Err(msg) = apply_hashed_admin_password(&mut lines, plain) {
            console.error(msg);
            return 1;
        }
        summary.push(["ADMIN_PASSWORD_HASH", "diperbarui dari stdin (scrypt)"]);
    } else if !non_interactive && !is_valid_password_hash(&existing_hash) {
        let pw_res = console
            .password("Password admin awal (min. 6 karakter, kosongkan untuk lewati)")
            .validate(|pw: &String| {
                if pw.is_empty() || pw.chars().count() >= 6 {
                    Ok(())
                } else {
                    Err("Password minimal 6 karakter.")
                }
            })
            .await;
        match pw_res {
            Ok(pw) if !pw.is_empty() => {
                if let Err(msg) = apply_hashed_admin_password(&mut lines, &pw) {
                    console.error(msg);
                    return 1;
                }
                summary.push(["ADMIN_PASSWORD_HASH", "dibuat baru (scrypt)"]);
            }
            Ok(_) => {
                summary.push(["ADMIN_PASSWORD_HASH", "dilewati"]);
            }
            Err(err) => {
                console.error(format!("Input dibatalkan: {err}"));
                return 1;
            }
        }
    } else if is_valid_password_hash(&existing_hash) {
        summary.push(["ADMIN_PASSWORD_HASH", "dipertahankan"]);
    } else {
        summary.push(["ADMIN_PASSWORD_HASH", "belum diisi"]);
    }

    let existing_pg_pw = get_env_value(&lines, "PGPASSWORD").unwrap_or_default();
    if existing_pg_pw.is_empty() {
        if skip_pg_password {
            summary.push(["PGPASSWORD", "dilewati (volume DB sudah ada)"]);
        } else {
            match generate_hex_secret(12) {
                Ok(secret) => {
                    set_env_value(&mut lines, "PGPASSWORD", &secret);
                    summary.push(["PGPASSWORD", "dibuat acak (24-hex)"]);
                }
                Err(err) => {
                    console.error(format!("Gagal membuat PGPASSWORD acak: {err}"));
                    return 1;
                }
            }
        }
    } else {
        summary.push(["PGPASSWORD", "dipertahankan"]);
    }

    if let Some(ref img) = postgres_image {
        let trimmed = img.trim();
        if !trimmed.is_empty() {
            set_env_value(&mut lines, "POSTGRES_IMAGE", trimmed);
            summary.push(["POSTGRES_IMAGE", "diatur"]);
        }
    }

    if let Err(err) = write_dotenv_atomic(&env_file, &lines) {
        console.error(format!("Gagal menulis {}: {err}", env_file.display()));
        return 1;
    }

    console.success(format!(
        "Konfigurasi tersimpan di {} (PORT={chosen_port}, HOST=0.0.0.0).",
        env_file.display()
    ));
    console.table(["Kunci", "Status"], summary);
    0
}

fn load_initial_dotenv(env_file: &Path, example: &Path) -> Result<String, String> {
    if env_file.exists() {
        return std::fs::read_to_string(env_file)
            .map_err(|e| format!("membaca {}: {e}", env_file.display()));
    }
    if example.exists() {
        return std::fs::read_to_string(example)
            .map_err(|e| format!("membaca template {}: {e}", example.display()));
    }
    Ok(default_dotenv_template().to_owned())
}

fn default_dotenv_template() -> &'static str {
    "APP_NAME=\"Providence\"\n\
     APP_ENV=local\n\
     APP_DEBUG=false\n\
     APP_KEY=\n\
     APP_URL=\n\
     HOST=0.0.0.0\n\
     PORT=9999\n\
     DATA_DIR=./data\n\
     AUTH_ENABLED=true\n\
     COOKIE_SECURE=auto\n\
     ADMIN_USERNAME=admin\n\
     ADMIN_PASSWORD=\n\
     ADMIN_PASSWORD_HASH=\n\
     PGDATABASE=providence\n\
     PGUSER=providence\n\
     PGPASSWORD=\n"
}

fn apply_hashed_admin_password(lines: &mut Vec<String>, plain: &str) -> Result<(), String> {
    validate_password(plain).map_err(|e| e.message)?;
    let hash = hash_password(plain).map_err(|e| e.message)?;
    set_env_value(lines, "ADMIN_PASSWORD_HASH", &format!("'{hash}'"));
    set_env_value(lines, "ADMIN_PASSWORD", "");
    Ok(())
}

fn generate_base64_app_key() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("getrandom: {e}"))?;
    Ok(format!("base64:{}", BASE64.encode(bytes)))
}

fn generate_hex_secret(num_bytes: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::fill(&mut bytes).map_err(|e| format!("getrandom: {e}"))?;
    Ok(hex::encode(bytes))
}

pub(crate) fn strip_dotenv_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

pub(crate) fn parse_dotenv_kv(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let without_export = trimmed.strip_prefix("export ").map(str::trim_start).unwrap_or(trimmed);
    let eq = without_export.find('=')?;
    let key = without_export[..eq].trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let val = without_export[eq + 1..].trim();
    Some((key, val))
}

pub(crate) fn get_env_value(lines: &[String], key: &str) -> Option<String> {
    let mut found = None;
    for line in lines {
        if let Some((k, v)) = parse_dotenv_kv(line)
            && k == key
        {
            found = Some(strip_dotenv_quotes(v).to_owned());
        }
    }
    found
}

fn set_env_value(lines: &mut Vec<String>, key: &str, value: &str) {
    let rendered = format!("{key}={value}");
    for line in lines.iter_mut() {
        if let Some((k, _)) = parse_dotenv_kv(line)
            && k == key
        {
            *line = rendered;
            return;
        }
    }
    lines.push(rendered);
}

fn write_dotenv_atomic(path: &Path, lines: &[String]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("membuat direktori {}: {e}", parent.display()))?;
    }
    let mut body = lines.join("\n");
    if !body.ends_with('\n') {
        body.push('\n');
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".env");
    let rand_suffix = generate_hex_secret(4)?;
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{rand_suffix}"));

    std::fs::write(&tmp_path, body.as_bytes())
        .map_err(|e| format!("menulis file sementara {}: {e}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("mengatur permission 0600 pada {}: {e}", tmp_path.display()))?;
    }

    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("memindahkan {} ke {}: {e}", tmp_path.display(), path.display()))?;
    Ok(())
}
