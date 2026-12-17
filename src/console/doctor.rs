use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use laravel::config::Section;
use laravel::config::server::Server;
use laravel::console::{Console, command};
use serde::Serialize;
use serde_json::json;

use crate::app::detect_lan_ipv4_addrs;
use crate::config::ProvidenceConfig;
use crate::config::providence::parse_bool_str;
use crate::console::setup::get_env_value;
use crate::services::auth_store::{AuthStore, is_valid_password_hash};
use crate::services::triage::TriageEngine;
use crate::services::triage::models::ClientServerConfig;

#[derive(Debug, Clone, Serialize)]
struct DoctorCheck {
    component: &'static str,
    status: &'static str,
    detail: String,
}

/// Periksa kesiapan runtime Providence (.env, APP_KEY, Auth/DB, DATA_DIR, integrasi, & LAN).
#[command("providence:doctor", visible_alias = "doctor")]
pub async fn doctor(
    /// Lokasi berkas .env yang diperiksa.
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
    /// Jalankan tes koneksi jaringan ke Wazuh, Ollama, MISP, IP Intel, dan Diptera yang terkonfigurasi.
    #[arg(long)]
    check_network: bool,
    /// Cetak laporan diagnostik dalam format JSON ke stdout.
    #[arg(long)]
    json: bool,
    auth: laravel::container::Inject<Arc<AuthStore>>,
    engine: laravel::container::Inject<Arc<TriageEngine>>,
    prov: Section<ProvidenceConfig>,
    server: Section<Server>,
    console: &mut Console,
) -> u8 {
    let mut checks: Vec<DoctorCheck> = Vec::new();
    let lines = std::fs::read_to_string(&env_file)
        .ok()
        .map(|s| s.lines().map(str::to_owned).collect::<Vec<_>>());

    checks.push(check_env_and_app_key(&env_file, lines.as_deref()));
    checks.push(check_auth_credentials(&prov, lines.as_deref()));
    checks.push(check_network_lan(&prov, &server));
    checks.push(check_data_dir(Path::new(&prov.data_dir)));
    checks.push(check_auth_store(&auth).await);

    let cfg = engine.get_client_config().await;
    checks.push(summarize_integrations(&cfg));

    if check_network {
        checks.extend(run_network_probes(&engine, &cfg).await);
    }

    let err_count = checks.iter().filter(|c| c.status == "ERROR").count();
    let warn_count = checks.iter().filter(|c| c.status == "WARN").count();
    let ok = err_count == 0;

    if json {
        let payload = json!({
            "ok": ok,
            "errors": err_count,
            "warnings": warn_count,
            "checks": checks,
        });
        console.line(payload.to_string());
    } else {
        let rows: Vec<[&str; 3]> = checks
            .iter()
            .map(|c| [c.component, c.status, c.detail.as_str()])
            .collect();
        console.table(["Komponen", "Status", "Detail"], rows);
        if err_count > 0 {
            console.error(format!(
                "Diagnostik selesai: {err_count} error, {warn_count} peringatan."
            ));
        } else if warn_count > 0 {
            console.warn(format!(
                "Diagnostik selesai: 0 error, {warn_count} peringatan."
            ));
        } else {
            console.success("Diagnostik selesai: semua komponen siap.");
        }
    }

    if ok { 0 } else { 1 }
}

fn check_env_and_app_key(env_file: &Path, lines: Option<&[String]>) -> DoctorCheck {
    let Some(lines) = lines else {
        return DoctorCheck {
            component: ".env & APP_KEY",
            status: "WARN",
            detail: format!(
                "{} tidak ditemukan (jalankan `providence setup` untuk membuat)",
                env_file.display()
            ),
        };
    };

    #[cfg(unix)]
    let perm_warn = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(env_file)
            .ok()
            .map(|m| m.permissions().mode() & 0o077 != 0)
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let perm_warn = false;

    let app_key = get_env_value(lines, "APP_KEY").unwrap_or_default();
    let app_key_ok = decode_app_key_len(&app_key) == Some(32);

    if !app_key_ok {
        DoctorCheck {
            component: ".env & APP_KEY",
            status: "WARN",
            detail: "APP_KEY belum 32-byte base64 (fallback ke .providence_config.key di DATA_DIR)"
                .to_owned(),
        }
    } else if perm_warn {
        DoctorCheck {
            component: ".env & APP_KEY",
            status: "WARN",
            detail: format!(
                "APP_KEY valid (32-byte), namun permission {} terbuka untuk group/other (sarankan chmod 600)",
                env_file.display()
            ),
        }
    } else {
        DoctorCheck {
            component: ".env & APP_KEY",
            status: "OK",
            detail: format!("{} ada (chmod aman) · APP_KEY valid 32-byte", env_file.display()),
        }
    }
}

fn decode_app_key_len(raw: &str) -> Option<usize> {
    let b64 = raw.trim().strip_prefix("base64:")?.trim();
    BASE64.decode(b64).ok().map(|b| b.len())
}

fn check_auth_credentials(prov: &ProvidenceConfig, lines: Option<&[String]>) -> DoctorCheck {
    let env_auth = lines
        .and_then(|l| get_env_value(l, "AUTH_ENABLED"))
        .map(|v| parse_bool_str(&v))
        .unwrap_or(prov.auth_enabled);
    if !env_auth {
        return DoctorCheck {
            component: "Auth & Kredensial",
            status: "WARN",
            detail: "AUTH_ENABLED=false (mode terbuka tanpa login)".to_owned(),
        };
    }

    let hash_val = lines
        .and_then(|l| get_env_value(l, "ADMIN_PASSWORD_HASH"))
        .or_else(|| prov.admin_password_hash.clone())
        .unwrap_or_default();
    let plain_val = lines
        .and_then(|l| get_env_value(l, "ADMIN_PASSWORD"))
        .or_else(|| prov.admin_password.clone())
        .unwrap_or_default();

    if !hash_val.is_empty() && !is_valid_password_hash(&hash_val) {
        return DoctorCheck {
            component: "Auth & Kredensial",
            status: "ERROR",
            detail: "ADMIN_PASSWORD_HASH tidak valid (harus format scrypt$<32-hex>$<128-hex>)"
                .to_owned(),
        };
    }

    if !plain_val.trim().is_empty() {
        return DoctorCheck {
            component: "Auth & Kredensial",
            status: "WARN",
            detail: "ADMIN_PASSWORD plaintext masih terisi di env; sarankan ganti ke ADMIN_PASSWORD_HASH via `setup --admin-password-stdin`"
                .to_owned(),
        };
    }

    if hash_val.is_empty() {
        return DoctorCheck {
            component: "Auth & Kredensial",
            status: "WARN",
            detail: "ADMIN_PASSWORD_HASH kosong (default admin password akan aktif saat DB kosong)"
                .to_owned(),
        };
    }

    DoctorCheck {
        component: "Auth & Kredensial",
        status: "OK",
        detail: format!(
            "AUTH_ENABLED=true · ADMIN_USERNAME={} · ADMIN_PASSWORD_HASH valid",
            prov.admin_username
        ),
    }
}

fn check_network_lan(prov: &ProvidenceConfig, server: &Server) -> DoctorCheck {
    let lan = detect_lan_ipv4_addrs();
    let lan_str = if lan.is_empty() {
        "tidak terdeteksi".to_owned()
    } else {
        lan.join(", ")
    };
    let pub_mode = if prov.public_url.trim().is_empty() {
        "auto"
    } else {
        prov.public_url.as_str()
    };
    let cookie_mode = if prov.cookie_secure_auto {
        "auto"
    } else if prov.cookie_secure {
        "true"
    } else {
        "false"
    };
    let bind_all = server.host == "0.0.0.0" || server.host == "::";
    DoctorCheck {
        component: "Jaringan & LAN/DHCP",
        status: if bind_all { "OK" } else { "WARN" },
        detail: format!(
            "bind={}:{} · COOKIE_SECURE={cookie_mode} · publicUrl={pub_mode} · LAN IP={lan_str}",
            server.host, server.port
        ),
    }
}

fn check_data_dir(dir: &Path) -> DoctorCheck {
    if let Err(err) = std::fs::create_dir_all(dir) {
        return DoctorCheck {
            component: "DATA_DIR",
            status: "ERROR",
            detail: format!("Tidak bisa membuat {}: {err}", dir.display()),
        };
    }

    let probe = dir.join(".doctor_write_probe");
    if let Err(err) = std::fs::write(&probe, b"ok") {
        return DoctorCheck {
            component: "DATA_DIR",
            status: "ERROR",
            detail: format!("Direktori {} tidak dapat ditulis: {err}", dir.display()),
        };
    }
    let _ = std::fs::remove_file(&probe);

    let has_cfg = dir.join("triage_config.json").exists();
    let has_state = dir.join("triage_state.json").exists();
    DoctorCheck {
        component: "DATA_DIR",
        status: "OK",
        detail: format!(
            "{} dapat ditulis · config={} · state={}",
            dir.display(),
            if has_cfg { "ada" } else { "baru" },
            if has_state { "ada" } else { "baru" }
        ),
    }
}

async fn check_auth_store(auth: &AuthStore) -> DoctorCheck {
    let backend = auth.backend_name();
    match auth.list_users().await {
        Ok(users) => DoctorCheck {
            component: "Auth Store",
            status: "OK",
            detail: format!("backend={backend} · {} user terdaftar", users.len()),
        },
        Err(err) => DoctorCheck {
            component: "Auth Store",
            status: "ERROR",
            detail: format!("backend={backend} gagal query user: {}", err.message),
        },
    }
}

fn summarize_integrations(cfg: &ClientServerConfig) -> DoctorCheck {
    let wazuh_ready = !cfg.wazuh.url.trim().is_empty();
    let ollama_ready = !cfg.ollama.base_url.trim().is_empty();
    let ollama_model = cfg.ollama.model.trim();

    DoctorCheck {
        component: "Integrasi Triage",
        status: if wazuh_ready && ollama_ready {
            "OK"
        } else {
            "WARN"
        },
        detail: format!(
            "Wazuh={} · Ollama={} ({}) · Jalur={} · PreScore={} · MISP={} · IPIntel={}",
            if wazuh_ready { "siap" } else { "belum" },
            if ollama_ready { "siap" } else { "belum" },
            if ollama_model.is_empty() { "-" } else { ollama_model },
            if cfg.lane_routing.enabled { "ON" } else { "OFF" },
            if cfg.pre_scoring.enabled { "ON" } else { "OFF" },
            if cfg.pre_scoring.misp_enabled { "ON" } else { "OFF" },
            if cfg.ip_intel.enabled { "ON" } else { "OFF" },
        ),
    }
}

async fn run_network_probes(engine: &TriageEngine, cfg: &ClientServerConfig) -> Vec<DoctorCheck> {
    let mut out = Vec::new();

    if !cfg.wazuh.url.trim().is_empty() {
        out.push(match engine.test_wazuh(None).await {
            Ok(res) => DoctorCheck {
                component: "Probe Wazuh",
                status: "OK",
                detail: format!("cluster={} ({} ms)", res.cluster_name, res.latency_ms),
            },
            Err(err) => DoctorCheck {
                component: "Probe Wazuh",
                status: "ERROR",
                detail: err.message,
            },
        });
    }

    if !cfg.ollama.base_url.trim().is_empty() {
        out.push(match engine.test_ollama(None).await {
            Ok(res) => DoctorCheck {
                component: "Probe Ollama",
                status: if res.ok && res.model_available {
                    "OK"
                } else {
                    "WARN"
                },
                detail: format!(
                    "model_tersedia={} · {} model ({} ms)",
                    res.model_available,
                    res.models.len(),
                    res.latency_ms
                ),
            },
            Err(err) => DoctorCheck {
                component: "Probe Ollama",
                status: "ERROR",
                detail: err.message,
            },
        });
    }

    if cfg.pre_scoring.misp_enabled {
        out.push(match engine.test_misp(None).await {
            Ok(res) => DoctorCheck {
                component: "Probe MISP",
                status: if res.ok { "OK" } else { "WARN" },
                detail: format!("{} ({} ms)", res.message, res.latency_ms),
            },
            Err(err) => DoctorCheck {
                component: "Probe MISP",
                status: "ERROR",
                detail: err.message,
            },
        });
    }

    if cfg.ip_intel.enabled {
        out.push(match engine.test_ip_intel(None).await {
            Ok(res) => DoctorCheck {
                component: "Probe IP Intel",
                status: if res.ok { "OK" } else { "WARN" },
                detail: format!("mode={} ({} ms)", res.mode, res.latency_ms),
            },
            Err(err) => DoctorCheck {
                component: "Probe IP Intel",
                status: "ERROR",
                detail: err.message,
            },
        });
    }

    if !cfg.diptera.url.trim().is_empty() {
        out.push(match engine.test_diptera(None, None, None).await {
            Ok(_) => DoctorCheck {
                component: "Probe Diptera",
                status: "OK",
                detail: "endpoint Diptera dapat dijangkau".to_owned(),
            },
            Err(err) => DoctorCheck {
                component: "Probe Diptera",
                status: "ERROR",
                detail: err.message,
            },
        });
    }

    out
}
