use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use laravel::http::{HeaderMap, header};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use scrypt::{Params as ScryptParams, scrypt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::config::providence::ProvidenceConfig;
use crate::services::triage::models::{AppError, format_ms_iso, now_iso, now_ms, random_hex};

pub const SESSION_COOKIE_NAME: &str = "providence_session";
pub const DEFAULT_SESSION_TTL_HOURS: u64 = 168;
pub const RATE_LIMIT_WINDOW_MS: i64 = 5 * 60 * 1000;
pub const RATE_LIMIT_MAX_ATTEMPTS: usize = 10;
pub const RATE_LIMIT_MAX_PER_IP: usize = 30;
pub const RATE_LIMIT_MAX_ENTRIES: usize = 10_000;

const DUMMY_PASSWORD_HASH: &str = "scrypt$00000000000000000000000000000000$00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

const COOKIE_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'%')
    .add(b';')
    .add(b'\\')
    .add(b',');

const SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin', 'analyst')),
      password_hash TEXT NOT NULL,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username))",
    "CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      user_agent TEXT
    )",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at)",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub is_active: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SeedInfo {
    pub seeded: bool,
    pub username: Option<String>,
    pub using_default_password: bool,
}

#[derive(Debug, Clone)]
pub struct LoginResult {
    pub token: String,
    pub user: AuthUser,
    pub max_age_sec: u64,
}

#[derive(Debug, Clone)]
struct UserRecord {
    id: String,
    username: String,
    display_name: String,
    role: String,
    password_hash: String,
    is_active: bool,
    created_at: String,
    updated_at: String,
}

impl UserRecord {
    fn into_auth_user(self) -> AuthUser {
        AuthUser {
            id: self.id,
            username: self.username,
            display_name: self.display_name,
            role: if self.role == "admin" {
                "admin".into()
            } else {
                "analyst".into()
            },
            is_active: self.is_active,
            created_at: Some(self.created_at),
            updated_at: Some(self.updated_at),
        }
    }
}

#[derive(Debug, Clone)]
struct SessionRecord {
    user_id: String,
    expires_at_ms: i64,
}

#[derive(Debug, Default)]
struct MemoryAuthDb {
    users: HashMap<String, UserRecord>,
    sessions: HashMap<String, SessionRecord>,
}

#[derive(Debug, Clone)]
struct RateLimitEntry {
    count: usize,
    reset_at_ms: i64,
}

#[derive(Debug, Clone)]
enum AuthBackend {
    Postgres(PgPool),
    Memory(Arc<RwLock<MemoryAuthDb>>),
}

#[derive(Debug, Clone)]
pub struct AuthStore {
    pub auth_enabled: bool,
    pub cookie_secure: bool,
    pub cookie_secure_auto: bool,
    backend: AuthBackend,
    max_age_sec: u64,
    admin_username: String,
    admin_display_name: String,
    admin_password: Option<String>,
    admin_password_hash: Option<String>,
    failed_attempts: Arc<RwLock<HashMap<String, RateLimitEntry>>>,
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    if password.is_empty() {
        return Err(AppError::bad_request("Password wajib diisi"));
    }
    let salt = random_hex(16);
    let params = ScryptParams::new(14, 8, 1, 64)
        .map_err(|e| AppError::with_status(500, format!("Scrypt params error: {e}")))?;
    let mut derived = [0u8; 64];
    scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut derived)
        .map_err(|e| AppError::with_status(500, format!("Scrypt hash error: {e}")))?;
    Ok(format!("scrypt${salt}${}", hex::encode(derived)))
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let mut parts = stored_hash.split('$');
    let (Some("scrypt"), Some(salt), Some(expected_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if salt.is_empty() || expected_hex.is_empty() {
        return false;
    }
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    let Ok(params) = ScryptParams::new(14, 8, 1, 64) else {
        return false;
    };
    let mut derived = [0u8; 64];
    if scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut derived).is_err() {
        return false;
    }
    if derived.len() != expected_bytes.len() {
        return false;
    }
    bool::from(derived.ct_eq(&expected_bytes))
}

pub fn is_valid_password_hash(val: &str) -> bool {
    let trimmed = val.trim();
    let mut parts = trimmed.split('$');
    let (Some("scrypt"), Some(salt), Some(hash), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    salt.len() == 32
        && salt.bytes().all(|b| b.is_ascii_hexdigit())
        && hash.len() == 128
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn hash_api_secret(secret: &str) -> Result<String, AppError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_request("Secret wajib diisi"));
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    Ok(format!("sha256${}", hex::encode(digest)))
}

pub fn verify_api_secret_hash(provided: &str, stored_hash: &str) -> bool {
    let raw_hash = stored_hash.trim();
    if provided.is_empty() || raw_hash.is_empty() {
        return false;
    }
    if raw_hash.starts_with("scrypt$") {
        return verify_password(provided, raw_hash);
    }
    let expected_hex = raw_hash.strip_prefix("sha256$").unwrap_or(raw_hash);
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    let actual = Sha256::digest(provided.as_bytes());
    bool::from(actual.as_slice().ct_eq(&expected_bytes))
}

pub fn hash_session_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn parse_cookies(cookie_header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if cookie_header.is_empty() {
        return out;
    }
    for chunk in cookie_header.split(';') {
        let Some(eq) = chunk.find('=') else {
            continue;
        };
        let key = chunk[..eq].trim();
        let val = chunk[eq + 1..].trim();
        if key.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(val)
            .decode_utf8()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| val.to_owned());
        out.insert(key.to_owned(), decoded);
    }
    out
}

pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        let cookies = parse_cookies(cookie_hdr);
        if let Some(tok) = cookies.get(SESSION_COOKIE_NAME)
            && !tok.is_empty()
        {
            return Some(tok.clone());
        }
    }
    if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_hdr.trim();
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let token = trimmed[7..].trim();
            if !token.is_empty() {
                return Some(token.to_owned());
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, max_age_sec: u64, secure: bool) -> String {
    let clamped = max_age_sec.max(60);
    let encoded = utf8_percent_encode(token, COOKIE_ENCODE_SET).to_string();
    let mut parts = vec![
        format!("{SESSION_COOKIE_NAME}={encoded}"),
        "Path=/".to_owned(),
        "HttpOnly".to_owned(),
        "SameSite=Lax".to_owned(),
        format!("Max-Age={clamped}"),
    ];
    if secure {
        parts.push("Secure".to_owned());
    }
    parts.join("; ")
}

pub fn build_clear_session_cookie(secure: bool) -> String {
    let mut parts = vec![
        format!("{SESSION_COOKIE_NAME}="),
        "Path=/".to_owned(),
        "HttpOnly".to_owned(),
        "SameSite=Lax".to_owned(),
        "Max-Age=0".to_owned(),
    ];
    if secure {
        parts.push("Secure".to_owned());
    }
    parts.join("; ")
}

pub fn validate_username(raw: &str) -> Result<String, AppError> {
    let username = raw.trim();
    if username.len() < 3 || username.len() > 40 {
        return Err(AppError::bad_request("Username harus 3 sampai 40 karakter"));
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AppError::bad_request(
            "Username hanya boleh huruf, angka, titik (.), garis bawah (_), atau tanda hubung (-)",
        ));
    }
    Ok(username.to_owned())
}

pub fn validate_password(raw: &str) -> Result<String, AppError> {
    if raw.chars().count() < 6 || raw.chars().count() > 128 {
        return Err(AppError::bad_request("Password harus 6 sampai 128 karakter"));
    }
    Ok(raw.to_owned())
}

pub fn validate_display_name(raw: Option<&str>, fallback: &str) -> Result<String, AppError> {
    let source = raw.unwrap_or(fallback).trim();
    let name: String = source.chars().take(80).collect();
    if name.is_empty() {
        return Err(AppError::bad_request("Nama tampilan wajib diisi"));
    }
    Ok(name)
}

pub fn validate_role(raw: Option<&str>) -> Result<String, AppError> {
    let r = raw.unwrap_or("analyst").trim().to_ascii_lowercase();
    if r != "admin" && r != "analyst" {
        return Err(AppError::bad_request("Role harus \"admin\" atau \"analyst\""));
    }
    Ok(r)
}

#[derive(Debug, Clone, Default)]
pub struct UpdateUserInput {
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub password: Option<String>,
}

impl AuthStore {
    pub fn new_memory(cfg: &ProvidenceConfig) -> Self {
        let ttl_hours = cfg.session_ttl_hours.max(1);
        Self {
            auth_enabled: cfg.auth_enabled,
            cookie_secure: cfg.cookie_secure,
            cookie_secure_auto: cfg.cookie_secure_auto,
            backend: AuthBackend::Memory(Arc::new(RwLock::new(MemoryAuthDb::default()))),
            max_age_sec: ttl_hours * 3600,
            admin_username: cfg.admin_username.clone(),
            admin_display_name: cfg.admin_display_name.clone(),
            admin_password: cfg.admin_password.clone(),
            admin_password_hash: cfg.admin_password_hash.clone(),
            failed_attempts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn connect_from_config(cfg: &ProvidenceConfig) -> Result<Self, AppError> {
        if !cfg.has_pg_config {
            return Ok(Self::new_memory(cfg));
        }
        let max_conns = cfg.pg_pool_max.max(1);
        let pool_opts = PgPoolOptions::new()
            .max_connections(max_conns)
            .idle_timeout(Duration::from_secs(30))
            .acquire_timeout(Duration::from_secs(5));

        let pool = if let Some(conn_str) = cfg
            .pg_connection_string
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut opts: PgConnectOptions = conn_str
                .parse()
                .map_err(|e| AppError::with_status(500, format!("DATABASE_URL tidak valid: {e}")))?;
            if cfg.pg_ssl {
                opts = opts.ssl_mode(PgSslMode::Require);
            }
            pool_opts.connect_lazy_with(opts)
        } else {
            let host = cfg
                .pg_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1");
            let mut opts = PgConnectOptions::new()
                .host(host)
                .port(cfg.pg_port)
                .database(&cfg.pg_database)
                .username(&cfg.pg_user)
                .password(&cfg.pg_password);
            if cfg.pg_ssl {
                opts = opts.ssl_mode(PgSslMode::Require);
            }
            pool_opts.connect_lazy_with(opts)
        };

        connect_with_retry(&pool, 15, Duration::from_secs(1)).await?;
        init_pg_schema(&pool).await?;

        let ttl_hours = cfg.session_ttl_hours.max(1);
        Ok(Self {
            auth_enabled: cfg.auth_enabled,
            cookie_secure: cfg.cookie_secure,
            cookie_secure_auto: cfg.cookie_secure_auto,
            backend: AuthBackend::Postgres(pool),
            max_age_sec: ttl_hours * 3600,
            admin_username: cfg.admin_username.clone(),
            admin_display_name: cfg.admin_display_name.clone(),
            admin_password: cfg.admin_password.clone(),
            admin_password_hash: cfg.admin_password_hash.clone(),
            failed_attempts: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            AuthBackend::Postgres(_) => "postgres",
            AuthBackend::Memory(_) => "memory",
        }
    }

    pub fn effective_cookie_secure(&self, is_https: bool) -> bool {
        if self.cookie_secure_auto {
            is_https
        } else {
            self.cookie_secure
        }
    }

    fn rate_limit_key(client_ip: &str, username: &str) -> String {
        let ip = if client_ip.trim().is_empty() {
            "unknown"
        } else {
            client_ip.trim()
        };
        format!("{ip}|{}", username.trim().to_ascii_lowercase())
    }

    fn rate_limit_ip_key(client_ip: &str) -> String {
        let ip = if client_ip.trim().is_empty() {
            "unknown"
        } else {
            client_ip.trim()
        };
        format!("ip|{ip}")
    }

    async fn check_rate_limit(&self, client_ip: &str, username: &str) -> Result<(), AppError> {
        let key = Self::rate_limit_key(client_ip, username);
        let ip_key = Self::rate_limit_ip_key(client_ip);
        let now = now_ms();
        let mut map = self.failed_attempts.write().await;
        if let Some(entry) = map.get(&key) {
            if now > entry.reset_at_ms {
                map.remove(&key);
            } else if entry.count >= RATE_LIMIT_MAX_ATTEMPTS {
                return Err(AppError::too_many_requests(
                    "Terlalu banyak percobaan login gagal. Coba lagi beberapa menit lagi.",
                ));
            }
        }
        if let Some(entry) = map.get(&ip_key) {
            if now > entry.reset_at_ms {
                map.remove(&ip_key);
            } else if entry.count >= RATE_LIMIT_MAX_PER_IP {
                return Err(AppError::too_many_requests(
                    "Terlalu banyak percobaan login gagal dari IP Anda. Coba lagi beberapa menit lagi.",
                ));
            }
        }
        Ok(())
    }

    async fn record_failed_attempt(&self, client_ip: &str, username: &str) {
        let key = Self::rate_limit_key(client_ip, username);
        let ip_key = Self::rate_limit_ip_key(client_ip);
        let now = now_ms();
        let mut map = self.failed_attempts.write().await;
        if map.len() >= 1000 {
            map.retain(|_, v| v.reset_at_ms > now);
        }
        for target_key in [key, ip_key] {
            if !map.contains_key(&target_key)
                && map.len() >= RATE_LIMIT_MAX_ENTRIES
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.reset_at_ms)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
            match map.get_mut(&target_key) {
                Some(cur) if now <= cur.reset_at_ms => {
                    cur.count += 1;
                }
                _ => {
                    map.insert(
                        target_key,
                        RateLimitEntry {
                            count: 1,
                            reset_at_ms: now + RATE_LIMIT_WINDOW_MS,
                        },
                    );
                }
            }
        }
    }

    async fn clear_failed_attempts(&self, client_ip: &str, username: &str) {
        let key = Self::rate_limit_key(client_ip, username);
        self.failed_attempts.write().await.remove(&key);
    }

    async fn count_users(&self) -> Result<i64, AppError> {
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query("SELECT COUNT(*)::bigint AS cnt FROM users")
                    .fetch_one(pool)
                    .await
                    .map_err(pg_err)?;
                Ok(row.try_get::<i64, _>("cnt").unwrap_or(0))
            }
            AuthBackend::Memory(mem) => Ok(mem.read().await.users.len() as i64),
        }
    }

    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, AppError> {
        let target = username.trim();
        if target.is_empty() {
            return Ok(None);
        }
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, username, display_name, role, password_hash, is_active,
                            created_at::text AS created_at, updated_at::text AS updated_at
                     FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1",
                )
                .bind(target)
                .fetch_optional(pool)
                .await
                .map_err(pg_err)?;
                Ok(row.map(row_to_user_record))
            }
            AuthBackend::Memory(mem) => {
                let guard = mem.read().await;
                Ok(guard
                    .users
                    .values()
                    .find(|u| u.username.eq_ignore_ascii_case(target))
                    .cloned())
            }
        }
    }

    async fn find_user_by_id(&self, id: &str) -> Result<Option<UserRecord>, AppError> {
        if id.is_empty() {
            return Ok(None);
        }
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, username, display_name, role, password_hash, is_active,
                            created_at::text AS created_at, updated_at::text AS updated_at
                     FROM users WHERE id = $1 LIMIT 1",
                )
                .bind(id)
                .fetch_optional(pool)
                .await
                .map_err(pg_err)?;
                Ok(row.map(row_to_user_record))
            }
            AuthBackend::Memory(mem) => Ok(mem.read().await.users.get(id).cloned()),
        }
    }

    async fn count_other_active_admins(&self, exclude_id: &str) -> Result<i64, AppError> {
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT COUNT(*)::bigint AS cnt FROM users WHERE role = 'admin' AND is_active = TRUE AND id <> $1",
                )
                .bind(exclude_id)
                .fetch_one(pool)
                .await
                .map_err(pg_err)?;
                Ok(row.try_get::<i64, _>("cnt").unwrap_or(0))
            }
            AuthBackend::Memory(mem) => {
                let guard = mem.read().await;
                let cnt = guard
                    .users
                    .values()
                    .filter(|u| u.id != exclude_id && u.role == "admin" && u.is_active)
                    .count();
                Ok(cnt as i64)
            }
        }
    }

    async fn insert_user_record(&self, rec: UserRecord) -> Result<UserRecord, AppError> {
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "INSERT INTO users (id, username, display_name, role, password_hash, is_active, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz)
                     RETURNING id, username, display_name, role, password_hash, is_active,
                               created_at::text AS created_at, updated_at::text AS updated_at",
                )
                .bind(&rec.id)
                .bind(&rec.username)
                .bind(&rec.display_name)
                .bind(&rec.role)
                .bind(&rec.password_hash)
                .bind(rec.is_active)
                .bind(&rec.created_at)
                .bind(&rec.updated_at)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    if is_unique_violation(&e) {
                        AppError::conflict(format!("Username \"{}\" sudah digunakan", rec.username))
                    } else {
                        pg_err(e)
                    }
                })?;
                Ok(row_to_user_record(row))
            }
            AuthBackend::Memory(mem) => {
                let mut guard = mem.write().await;
                guard.users.insert(rec.id.clone(), rec.clone());
                Ok(rec)
            }
        }
    }

    pub async fn ensure_default_admin(&self) -> Result<SeedInfo, AppError> {
        if self.count_users().await? > 0 {
            return Ok(SeedInfo {
                seeded: false,
                username: None,
                using_default_password: false,
            });
        }

        let raw_user = if self.admin_username.trim().is_empty() {
            "admin".to_owned()
        } else {
            self.admin_username.trim().to_owned()
        };
        let raw_display = if self.admin_display_name.trim().is_empty() {
            "Administrator".to_owned()
        } else {
            self.admin_display_name.trim().to_owned()
        };

        let pre_hashed = self
            .admin_password_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (password_hash, using_default_password) = if let Some(hash) = pre_hashed {
            if !is_valid_password_hash(hash) {
                return Err(AppError::bad_request(
                    "ADMIN_PASSWORD_HASH tidak valid (gunakan format scrypt$<salt>$<hash> dari: cargo run -- hash-credential hash <password>)",
                ));
            }
            (hash.to_owned(), false)
        } else {
            let raw_pw = self
                .admin_password
                .as_deref()
                .filter(|s| s.chars().count() >= 6)
                .unwrap_or("admin123");
            (hash_password(raw_pw)?, raw_pw == "admin123")
        };

        let now = now_iso();
        let rec = UserRecord {
            id: format!("usr_{}", random_hex(6)),
            username: raw_user.clone(),
            display_name: raw_display,
            role: "admin".into(),
            password_hash,
            is_active: true,
            created_at: now.clone(),
            updated_at: now,
        };

        match self.insert_user_record(rec).await {
            Ok(_) => Ok(SeedInfo {
                seeded: true,
                username: Some(raw_user),
                using_default_password,
            }),
            Err(err) if err.status == 409 => Ok(SeedInfo {
                seeded: false,
                username: Some(raw_user),
                using_default_password: false,
            }),
            Err(err) => Err(err),
        }
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        user_agent: &str,
        client_ip: &str,
    ) -> Result<LoginResult, AppError> {
        let clean_user = username.trim();
        if clean_user.is_empty() || password.is_empty() {
            return Err(AppError::bad_request("Username dan password wajib diisi"));
        }

        self.check_rate_limit(client_ip, clean_user).await?;

        let row = self.find_user_by_username(clean_user).await?;
        let valid = match &row {
            Some(u) => verify_password(password, &u.password_hash) && u.is_active,
            None => {
                let _ = verify_password(password, DUMMY_PASSWORD_HASH);
                false
            }
        };

        if !valid {
            self.record_failed_attempt(client_ip, clean_user).await;
            return Err(AppError::unauthorized("Username atau password salah", None));
        }

        self.clear_failed_attempts(client_ip, clean_user).await;
        let user = row.expect("checked valid");

        let token = random_hex(32);
        let token_hash = hash_session_token(&token);
        let now = now_ms();
        let expires_ms = now + (self.max_age_sec as i64) * 1000;
        let expires_at = format_ms_iso(expires_ms);
        let now_str = format_ms_iso(now);
        let ua: Option<String> = {
            let trimmed: String = user_agent.chars().take(300).collect();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        };

        match &self.backend {
            AuthBackend::Postgres(pool) => {
                sqlx::query("DELETE FROM sessions WHERE expires_at <= NOW()")
                    .execute(pool)
                    .await
                    .map_err(pg_err)?;
                sqlx::query(
                    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at, last_seen_at, user_agent)
                     VALUES ($1, $2, $3::timestamptz, $4::timestamptz, $5::timestamptz, $6)",
                )
                .bind(&token_hash)
                .bind(&user.id)
                .bind(&expires_at)
                .bind(&now_str)
                .bind(&now_str)
                .bind(ua.as_deref())
                .execute(pool)
                .await
                .map_err(pg_err)?;
            }
            AuthBackend::Memory(mem) => {
                let mut guard = mem.write().await;
                guard.sessions.retain(|_, s| s.expires_at_ms > now);
                guard.sessions.insert(
                    token_hash,
                    SessionRecord {
                        user_id: user.id.clone(),
                        expires_at_ms: expires_ms,
                    },
                );
            }
        }

        Ok(LoginResult {
            token,
            user: user.into_auth_user(),
            max_age_sec: self.max_age_sec,
        })
    }

    pub async fn authenticate_headers(&self, headers: &HeaderMap) -> Result<Option<AuthUser>, AppError> {
        let Some(token) = extract_session_token(headers) else {
            return Ok(None);
        };
        let token_hash = hash_session_token(&token);

        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT u.id, u.username, u.display_name, u.role, u.password_hash, u.is_active,
                            u.created_at::text AS created_at, u.updated_at::text AS updated_at
                     FROM sessions s
                     JOIN users u ON u.id = s.user_id
                     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.is_active = TRUE
                     LIMIT 1",
                )
                .bind(&token_hash)
                .fetch_optional(pool)
                .await
                .map_err(pg_err)?;
                Ok(row.map(|r| row_to_user_record(r).into_auth_user()))
            }
            AuthBackend::Memory(mem) => {
                let now = now_ms();
                let mut guard = mem.write().await;
                let Some(sess) = guard.sessions.get(&token_hash).cloned() else {
                    return Ok(None);
                };
                if sess.expires_at_ms <= now {
                    guard.sessions.remove(&token_hash);
                    return Ok(None);
                }
                let Some(user) = guard.users.get(&sess.user_id).cloned() else {
                    return Ok(None);
                };
                if !user.is_active {
                    return Ok(None);
                }
                Ok(Some(user.into_auth_user()))
            }
        }
    }

    pub async fn logout(&self, token: &str) -> Result<(), AppError> {
        if token.is_empty() {
            return Ok(());
        }
        let token_hash = hash_session_token(token);
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
                    .bind(&token_hash)
                    .execute(pool)
                    .await
                    .map_err(pg_err)?;
            }
            AuthBackend::Memory(mem) => {
                mem.write().await.sessions.remove(&token_hash);
            }
        }
        Ok(())
    }

    async fn revoke_user_sessions(
        &self,
        user_id: &str,
        except_token: Option<&str>,
    ) -> Result<(), AppError> {
        let except_hash = except_token.map(hash_session_token);
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                if let Some(ex) = except_hash {
                    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
                        .bind(user_id)
                        .bind(ex)
                        .execute(pool)
                        .await
                        .map_err(pg_err)?;
                } else {
                    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
                        .bind(user_id)
                        .execute(pool)
                        .await
                        .map_err(pg_err)?;
                }
            }
            AuthBackend::Memory(mem) => {
                let mut guard = mem.write().await;
                guard.sessions.retain(|k, s| {
                    !(s.user_id == user_id
                        && except_hash.as_ref().is_none_or(|ex| ex != k))
                });
            }
        }
        Ok(())
    }

    pub async fn change_own_password(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
        current_token: Option<&str>,
    ) -> Result<(), AppError> {
        let user = self
            .find_user_by_id(user_id)
            .await?
            .filter(|u| u.is_active)
            .ok_or_else(|| AppError::not_found("User tidak ditemukan"))?;

        if !verify_password(current_password, &user.password_hash) {
            return Err(AppError::unauthorized("Password saat ini salah", None));
        }

        let clean_new = validate_password(new_password)?;
        let next_hash = hash_password(&clean_new)?;
        let now = now_iso();

        match &self.backend {
            AuthBackend::Postgres(pool) => {
                sqlx::query(
                    "UPDATE users SET password_hash = $1, updated_at = $2::timestamptz WHERE id = $3",
                )
                .bind(&next_hash)
                .bind(&now)
                .bind(user_id)
                .execute(pool)
                .await
                .map_err(pg_err)?;
            }
            AuthBackend::Memory(mem) => {
                let mut guard = mem.write().await;
                if let Some(u) = guard.users.get_mut(user_id) {
                    u.password_hash = next_hash;
                    u.updated_at = now;
                }
            }
        }

        self.revoke_user_sessions(user_id, current_token).await?;
        Ok(())
    }

    pub async fn list_users(&self) -> Result<Vec<AuthUser>, AppError> {
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT id, username, display_name, role, '' AS password_hash, is_active,
                            created_at::text AS created_at, updated_at::text AS updated_at
                     FROM users
                     ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, created_at ASC",
                )
                .fetch_all(pool)
                .await
                .map_err(pg_err)?;
                Ok(rows
                    .into_iter()
                    .map(|r| row_to_user_record(r).into_auth_user())
                    .collect())
            }
            AuthBackend::Memory(mem) => {
                let guard = mem.read().await;
                let mut list: Vec<UserRecord> = guard.users.values().cloned().collect();
                list.sort_by(|a, b| {
                    let ra = if a.role == "admin" { 0 } else { 1 };
                    let rb = if b.role == "admin" { 0 } else { 1 };
                    ra.cmp(&rb).then_with(|| a.created_at.cmp(&b.created_at))
                });
                Ok(list.into_iter().map(UserRecord::into_auth_user).collect())
            }
        }
    }

    pub async fn create_user(
        &self,
        username: &str,
        display_name: Option<&str>,
        password: &str,
        role: Option<&str>,
    ) -> Result<AuthUser, AppError> {
        let clean_username = validate_username(username)?;
        let clean_role = validate_role(role)?;
        let clean_password = validate_password(password)?;
        let clean_display = validate_display_name(display_name, &clean_username)?;

        if self.find_user_by_username(&clean_username).await?.is_some() {
            return Err(AppError::conflict(format!(
                "Username \"{clean_username}\" sudah digunakan"
            )));
        }

        let now = now_iso();
        let rec = UserRecord {
            id: format!("usr_{}", random_hex(6)),
            username: clean_username,
            display_name: clean_display,
            role: clean_role,
            password_hash: hash_password(&clean_password)?,
            is_active: true,
            created_at: now.clone(),
            updated_at: now,
        };
        let inserted = self.insert_user_record(rec).await?;
        Ok(inserted.into_auth_user())
    }

    pub async fn update_user(
        &self,
        target_id: &str,
        input: UpdateUserInput,
        actor_user: Option<&AuthUser>,
        current_token: Option<&str>,
    ) -> Result<AuthUser, AppError> {
        let target = self
            .find_user_by_id(target_id)
            .await?
            .ok_or_else(|| AppError::not_found("User tidak ditemukan"))?;

        let next_display = match input.display_name.as_deref() {
            Some(dn) => validate_display_name(Some(dn), &target.username)?,
            None => target.display_name.clone(),
        };
        let next_role = match input.role.as_deref() {
            Some(r) => validate_role(Some(r))?,
            None => target.role.clone(),
        };
        let next_active = input.is_active.unwrap_or(target.is_active);
        let has_pw_change = input
            .password
            .as_deref()
            .is_some_and(|p| !p.is_empty());
        let next_pw_hash = if has_pw_change {
            let pw = validate_password(input.password.as_deref().unwrap_or_default())?;
            hash_password(&pw)?
        } else {
            target.password_hash.clone()
        };

        if actor_user.is_some_and(|a| a.id == target_id) && !next_active {
            return Err(AppError::bad_request(
                "Tidak dapat menonaktifkan akun Anda sendiri",
            ));
        }

        let was_active_admin = target.role == "admin" && target.is_active;
        let remains_active_admin = next_role == "admin" && next_active;
        if was_active_admin
            && !remains_active_admin
            && self.count_other_active_admins(target_id).await? < 1
        {
            return Err(AppError::bad_request(
                "Harus ada minimal satu akun admin yang aktif",
            ));
        }

        let now = now_iso();
        let updated = match &self.backend {
            AuthBackend::Postgres(pool) => {
                let row = sqlx::query(
                    "UPDATE users
                     SET display_name = $1, role = $2, is_active = $3, password_hash = $4, updated_at = $5::timestamptz
                     WHERE id = $6
                     RETURNING id, username, display_name, role, password_hash, is_active,
                               created_at::text AS created_at, updated_at::text AS updated_at",
                )
                .bind(&next_display)
                .bind(&next_role)
                .bind(next_active)
                .bind(&next_pw_hash)
                .bind(&now)
                .bind(target_id)
                .fetch_one(pool)
                .await
                .map_err(pg_err)?;
                row_to_user_record(row)
            }
            AuthBackend::Memory(mem) => {
                let mut guard = mem.write().await;
                let u = guard
                    .users
                    .get_mut(target_id)
                    .ok_or_else(|| AppError::not_found("User tidak ditemukan"))?;
                u.display_name = next_display;
                u.role = next_role;
                u.is_active = next_active;
                u.password_hash = next_pw_hash;
                u.updated_at = now;
                u.clone()
            }
        };

        if !next_active {
            self.revoke_user_sessions(target_id, None).await?;
        } else if has_pw_change {
            let keep_tok = if actor_user.is_some_and(|a| a.id == target_id) {
                current_token
            } else {
                None
            };
            self.revoke_user_sessions(target_id, keep_tok).await?;
        }

        Ok(updated.into_auth_user())
    }

    pub async fn delete_user(
        &self,
        target_id: &str,
        actor_user: Option<&AuthUser>,
    ) -> Result<(), AppError> {
        if actor_user.is_some_and(|a| a.id == target_id) {
            return Err(AppError::bad_request(
                "Tidak dapat menghapus akun Anda sendiri yang sedang login",
            ));
        }
        let target = self
            .find_user_by_id(target_id)
            .await?
            .ok_or_else(|| AppError::not_found("User tidak ditemukan"))?;

        if target.role == "admin"
            && target.is_active
            && self.count_other_active_admins(target_id).await? < 1
        {
            return Err(AppError::bad_request(
                "Tidak dapat menghapus satu-satunya admin yang aktif",
            ));
        }

        self.revoke_user_sessions(target_id, None).await?;
        match &self.backend {
            AuthBackend::Postgres(pool) => {
                sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(target_id)
                    .execute(pool)
                    .await
                    .map_err(pg_err)?;
            }
            AuthBackend::Memory(mem) => {
                mem.write().await.users.remove(target_id);
            }
        }
        Ok(())
    }
}

async fn connect_with_retry(
    pool: &PgPool,
    max_attempts: usize,
    delay: Duration,
) -> Result<(), AppError> {
    let mut last_err: Option<sqlx::Error> = None;
    for attempt in 1..=max_attempts {
        match sqlx::query("SELECT 1").execute(pool).await {
            Ok(_) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < max_attempts {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(AppError::with_status(
        500,
        last_err
            .map(|e| format!("Gagal terhubung ke PostgreSQL: {e}"))
            .unwrap_or_else(|| "Gagal terhubung ke PostgreSQL".to_owned()),
    ))
}

async fn init_pg_schema(pool: &PgPool) -> Result<(), AppError> {
    for stmt in SCHEMA_STATEMENTS {
        sqlx::query(*stmt).execute(pool).await.map_err(pg_err)?;
    }
    Ok(())
}

fn row_to_user_record(row: sqlx::postgres::PgRow) -> UserRecord {
    UserRecord {
        id: row.try_get("id").unwrap_or_default(),
        username: row.try_get("username").unwrap_or_default(),
        display_name: row.try_get("display_name").unwrap_or_default(),
        role: row.try_get("role").unwrap_or_else(|_| "analyst".into()),
        password_hash: row.try_get("password_hash").unwrap_or_default(),
        is_active: row.try_get("is_active").unwrap_or(true),
        created_at: row.try_get("created_at").unwrap_or_default(),
        updated_at: row.try_get("updated_at").unwrap_or_default(),
    }
}

fn pg_err(err: sqlx::Error) -> AppError {
    AppError::with_status(500, format!("Database error: {err}"))
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "23505")
}
