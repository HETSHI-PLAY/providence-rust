use laravel::config::{Env, Section};

pub const DEFAULT_KNOWN_TENANTS: &[&str] = &[
    "wicida",
    "instikibali",
    "petra",
    "praditauniversity",
    "sgu",
    "ikmicirebon",
];

#[derive(Debug, Clone, Section)]
pub struct ProvidenceConfig {
    #[env(with = data_dir_from_env, default = "data")]
    pub data_dir: String,

    #[env(with = public_url_from_env, default = "")]
    pub public_url: String,

    #[env(with = diptera_url_from_env, default = "")]
    pub diptera_url: String,

    #[env(with = default_workspace_from_env, default = "asoc")]
    pub default_workspace: String,

    #[env(with = known_tenants_from_env)]
    pub known_tenants: Vec<String>,

    #[env(with = trusted_proxies_from_env)]
    pub trusted_proxies: Vec<String>,

    #[env(with = has_pg_config_from_env, default = false)]
    pub has_pg_config: bool,

    #[env(with = auth_enabled_from_env, default = false)]
    pub auth_enabled: bool,

    #[env(with = session_ttl_hours_from_env, default = 168)]
    pub session_ttl_hours: u64,

    #[env(with = cookie_secure_from_env, default = false)]
    pub cookie_secure: bool,

    #[env(with = cookie_secure_auto_from_env, default = false)]
    pub cookie_secure_auto: bool,

    #[env(with = admin_username_from_env, default = "admin")]
    pub admin_username: String,

    #[env(with = admin_display_name_from_env, default = "Administrator")]
    pub admin_display_name: String,

    #[env("ADMIN_PASSWORD")]
    pub admin_password: Option<String>,

    #[env("ADMIN_PASSWORD_HASH")]
    pub admin_password_hash: Option<String>,

    #[env("DATABASE_URL")]
    pub pg_connection_string: Option<String>,

    #[env("PGHOST")]
    pub pg_host: Option<String>,

    #[env("PGPORT", default = 5432)]
    pub pg_port: u16,

    #[env(with = pg_database_from_env, default = "providence")]
    pub pg_database: String,

    #[env(with = pg_user_from_env, default = "providence")]
    pub pg_user: String,

    #[env("PGPASSWORD", "POSTGRES_PASSWORD", default = "")]
    pub pg_password: String,

    #[env(with = pg_ssl_from_env, default = false)]
    pub pg_ssl: bool,

    #[env("PGPOOL_MAX", default = 10)]
    pub pg_pool_max: u32,

    #[env(with = ip_intel_enabled_from_env, default = false)]
    pub ip_intel_enabled: bool,

    #[env(with = ip_intel_mode_from_env, default = "sidecar")]
    pub ip_intel_mode: String,

    #[env(with = ip_intel_sidecar_url_from_env, default = "http://127.0.0.1:8899")]
    pub ip_intel_sidecar_url: String,

    #[env(with = ip_intel_pg_host_from_env, default = "127.0.0.1")]
    pub ip_intel_pg_host: String,

    #[env(with = ip_intel_pg_port_from_env, default = 5433)]
    pub ip_intel_pg_port: u16,

    #[env(with = ip_intel_pg_database_from_env, default = "")]
    pub ip_intel_pg_database: String,

    #[env(with = ip_intel_pg_user_from_env, default = "ip_intel_read_login")]
    pub ip_intel_pg_user: String,

    #[env("IP_INTEL_PGPASSWORD", default = "")]
    pub ip_intel_pg_password: String,

    #[env(with = ip_intel_pg_ssl_mode_from_env, default = "disable")]
    pub ip_intel_pg_ssl_mode: String,
}

pub fn parse_bool_str(val: &str) -> bool {
    matches!(val.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
}

pub fn parse_json_or_csv_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(parsed) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
        return parsed
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => s.trim().to_owned(),
                other => other.to_string().trim().trim_matches('"').to_owned(),
            })
            .filter(|s| !s.is_empty())
            .collect();
    }
    trimmed
        .split(['\n', ','])
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

pub fn has_postgres_config(env: &Env) -> bool {
    env.get::<String>("DATABASE_URL")
        .is_some_and(|s| !s.trim().is_empty())
        || env
            .get::<String>("PGHOST")
            .is_some_and(|s| !s.trim().is_empty())
}

fn data_dir_from_env(env: &Env) -> Option<String> {
    env.get::<String>("DATA_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn public_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("PROVIDENCE_PUBLIC_URL")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
}

fn diptera_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("DIPTERA_URL")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
}

fn default_workspace_from_env(env: &Env) -> Option<String> {
    let raw = env.get::<String>("DIPTERA_DEFAULT_WORKSPACE")?;
    Some(if raw.trim().eq_ignore_ascii_case("soc") {
        "soc".to_owned()
    } else {
        "asoc".to_owned()
    })
}

fn known_tenants_from_env(env: &Env) -> Option<Vec<String>> {
    let raw = env
        .get::<String>("KNOWN_TENANTS")
        .or_else(|| env.get::<String>("ASOC_TENANT_OPTIONS"));
    let parsed = raw.map(|s| parse_json_or_csv_list(&s)).unwrap_or_default();
    if parsed.is_empty() {
        Some(DEFAULT_KNOWN_TENANTS.iter().map(|s| (*s).to_owned()).collect())
    } else {
        Some(parsed)
    }
}

fn trusted_proxies_from_env(env: &Env) -> Option<Vec<String>> {
    let parsed = env
        .get::<String>("TRUSTED_PROXIES")
        .map(|s| parse_json_or_csv_list(&s))
        .unwrap_or_default();
    if parsed.is_empty() {
        Some(vec!["127.0.0.1".to_owned(), "::1".to_owned()])
    } else {
        Some(parsed)
    }
}

fn has_pg_config_from_env(env: &Env) -> Option<bool> {
    Some(has_postgres_config(env))
}

fn auth_enabled_from_env(env: &Env) -> Option<bool> {
    if let Some(raw) = env.get::<String>("AUTH_ENABLED")
        && !raw.trim().is_empty()
    {
        return Some(parse_bool_str(&raw));
    }
    Some(has_postgres_config(env))
}

fn session_ttl_hours_from_env(env: &Env) -> Option<u64> {
    let raw = env.get::<String>("SESSION_TTL_HOURS")?;
    let parsed = raw.trim().parse::<u64>().ok()?;
    Some(parsed.max(1))
}

fn cookie_secure_from_env(env: &Env) -> Option<bool> {
    env.get::<String>("COOKIE_SECURE").map(|s| parse_bool_str(&s))
}

fn cookie_secure_auto_from_env(env: &Env) -> Option<bool> {
    env.get::<String>("COOKIE_SECURE")
        .map(|s| s.trim().eq_ignore_ascii_case("auto"))
}

fn admin_username_from_env(env: &Env) -> Option<String> {
    env.get::<String>("ADMIN_USERNAME")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn admin_display_name_from_env(env: &Env) -> Option<String> {
    env.get::<String>("ADMIN_DISPLAY_NAME")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}


fn pg_database_from_env(env: &Env) -> Option<String> {
    env.get::<String>("PGDATABASE")
        .or_else(|| env.get::<String>("POSTGRES_DB"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn pg_user_from_env(env: &Env) -> Option<String> {
    env.get::<String>("PGUSER")
        .or_else(|| env.get::<String>("POSTGRES_USER"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn pg_ssl_from_env(env: &Env) -> Option<bool> {
    env.get::<String>("PGSSL").map(|s| parse_bool_str(&s))
}

fn ip_intel_enabled_from_env(env: &Env) -> Option<bool> {
    env.get::<String>("IP_INTEL_ENABLED")
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_bool_str(&s))
}

fn ip_intel_mode_from_env(env: &Env) -> Option<String> {
    let raw = env.get::<String>("IP_INTEL_MODE")?.trim().to_ascii_lowercase();
    match raw.as_str() {
        "sidecar" | "postgres" => Some(raw),
        _ => None,
    }
}

fn ip_intel_sidecar_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("IP_INTEL_SIDECAR_URL")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
}

fn ip_intel_pg_host_from_env(env: &Env) -> Option<String> {
    env.get::<String>("IP_INTEL_PGHOST")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn ip_intel_pg_port_from_env(env: &Env) -> Option<u16> {
    env.get::<String>("IP_INTEL_PGPORT")?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
}

fn ip_intel_pg_database_from_env(env: &Env) -> Option<String> {
    env.get::<String>("IP_INTEL_PGDATABASE")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn ip_intel_pg_user_from_env(env: &Env) -> Option<String> {
    env.get::<String>("IP_INTEL_PGUSER")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn ip_intel_pg_ssl_mode_from_env(env: &Env) -> Option<String> {
    let raw = env.get::<String>("IP_INTEL_PGSSL")?.trim().to_ascii_lowercase();
    match raw.as_str() {
        "disable" | "prefer" | "require" => Some(raw),
        "true" | "1" | "yes" => Some("require".into()),
        "false" | "0" | "no" => Some("disable".into()),
        _ => None,
    }
}
