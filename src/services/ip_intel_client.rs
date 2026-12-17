use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
use tokio::sync::RwLock;

use crate::services::triage::models::{AppError, IpIntelConfig, IpIntelSummary, now_ms};
use crate::services::wazuh_client::request_json;

const IP_COLUMN_CANDIDATES: &[&str] = &["ip", "ip_address", "src_ip", "address"];
const MAX_INTEL_CACHE_ENTRIES: usize = 10_000;
const DB_LOOKUP_CHUNK_SIZE: usize = 200;
const SIDECAR_LOOKUP_CHUNK_SIZE: usize = 50;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestIpIntelResult {
    pub ok: bool,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_sample_count: Option<usize>,
    pub latency_ms: i64,
    pub tables_found: Vec<String>,
    pub cache_count: Option<i64>,
    pub reputation_count: Option<i64>,
    pub events_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
struct TableSpec {
    table_name: &'static str,
    lookup_sql: &'static str,
    prefix_sql: Option<&'static str>,
    outcome_sql: Option<&'static str>,
}

#[derive(Debug, Clone, Default)]
struct DetectedSchema {
    cache: Option<TableSpec>,
    reputation: Option<TableSpec>,
    events: Option<TableSpec>,
}

#[derive(Debug)]
struct CachedPool {
    fingerprint: String,
    pool: PgPool,
    schema: DetectedSchema,
}

#[derive(Debug, Default)]
pub struct IpIntelClient {
    pool_state: RwLock<Option<CachedPool>>,
    cache: RwLock<HashMap<String, (i64, IpIntelSummary)>>,
}

impl IpIntelClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn clear_cache(&self) {
        self.cache.write().await.clear();
        *self.pool_state.write().await = None;
    }

    pub async fn prime_cache(&self, entries: Vec<IpIntelSummary>, ttl_sec: u64) {
        let expires_at = now_ms() + (ttl_sec.max(1) as i64) * 1000;
        let mut cache = self.cache.write().await;
        for entry in entries {
            let ip = entry.ip.trim().to_owned();
            if ip.is_empty() {
                continue;
            }
            cache.insert(ip, (expires_at, entry));
        }
    }

    pub async fn test_connection(&self, cfg: &IpIntelConfig) -> Result<TestIpIntelResult, AppError> {
        if !cfg.mode.trim().eq_ignore_ascii_case("postgres") {
            return self.test_sidecar_connection(cfg).await;
        }
        validate_pg_config(cfg)?;
        let started = now_ms();
        let timeout_dur = Duration::from_secs(cfg.query_timeout_sec.clamp(1, 30));

        let res = tokio::time::timeout(timeout_dur, async {
            let pool = connect_pg_pool(cfg).await.map_err(AppError::bad_request)?;
            sqlx::query("SELECT 1")
                .execute(&pool)
                .await
                .map_err(|e| AppError::bad_request(format!("Gagal query PostgreSQL IP Intel: {e}")))?;

            let schema = detect_schema(&pool)
                .await
                .map_err(|e| AppError::bad_request(format!("Gagal membaca skema IP Intel: {e}")))?;

            let mut tables_found = Vec::new();
            let mut cache_count = None;
            let mut reputation_count = None;
            let mut events_count = None;

            if let Some(ref spec) = schema.cache {
                tables_found.push(spec.table_name.to_owned());
                cache_count = count_table_rows(&pool, "SELECT COUNT(*)::bigint FROM ip_intel_cache").await;
            }
            if let Some(ref spec) = schema.reputation {
                tables_found.push(spec.table_name.to_owned());
                reputation_count = count_table_rows(&pool, "SELECT COUNT(*)::bigint FROM ip_intel_reputation").await;
            }
            if let Some(ref spec) = schema.events {
                tables_found.push(spec.table_name.to_owned());
                events_count = count_table_rows(&pool, "SELECT COUNT(*)::bigint FROM ip_intel_events").await;
            }

            let warning = if tables_found.is_empty() {
                Some("Koneksi PostgreSQL berhasil, namun tabel ip_intel_cache / ip_intel_reputation / ip_intel_events tidak ditemukan di schema aktif.".into())
            } else {
                None
            };

            Ok::<_, AppError>(TestIpIntelResult {
                ok: true,
                mode: "postgres".into(),
                sidecar_url: None,
                cached_sample_count: None,
                latency_ms: (now_ms() - started).max(0),
                tables_found,
                cache_count,
                reputation_count,
                events_count,
                warning,
            })
        })
        .await;

        match res {
            Ok(inner) => inner,
            Err(_) => Err(AppError::with_status(
                504,
                format!(
                    "Timeout menghubungkan ke PostgreSQL IP Intel ({}s).",
                    cfg.query_timeout_sec.clamp(1, 30)
                ),
            )),
        }
    }

    async fn test_sidecar_connection(&self, cfg: &IpIntelConfig) -> Result<TestIpIntelResult, AppError> {
        let clean_url = cfg.sidecar_url.trim().trim_end_matches('/').to_owned();
        if clean_url.is_empty() {
            return Err(AppError::bad_request(
                "URL Neuropetra Sidecar wajib diisi (mis. http://127.0.0.1:8899).",
            ));
        }
        let mut parsed = url::Url::parse(&clean_url)
            .map_err(|_| AppError::bad_request(format!("URL Neuropetra Sidecar tidak valid: {clean_url}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::bad_request(
                "URL Neuropetra Sidecar harus menggunakan http:// atau https://.",
            ));
        }
        let base_path = parsed.path().trim_end_matches('/');
        parsed.set_path(&format!("{base_path}/ip-intel"));
        parsed.query_pairs_mut().append_pair("ips", "1.1.1.1");

        let started = now_ms();
        let timeout_ms = cfg.query_timeout_sec.clamp(1, 30) * 1000;
        let (_, resp_json, raw_text) = request_json(
            parsed.as_str(),
            reqwest::Method::GET,
            None,
            true,
            timeout_ms,
            None,
        )
        .await?;

        let Some(ref json_val) = resp_json else {
            return Err(AppError::bad_request(format!(
                "Respons Neuropetra Sidecar bukan JSON valid: {}",
                raw_text.chars().take(180).collect::<String>()
            )));
        };

        let is_valid_probe = json_val.get("cached").is_some()
            || json_val.get("status").and_then(Value::as_str) == Some("ok")
            || json_val.get("connected").is_some();
        if !is_valid_probe {
            return Err(AppError::bad_request(
                "Endpoint /ip-intel tidak mengembalikan format Neuropetra Sidecar (`cached` / `status` / `connected`).",
            ));
        }

        let cached_sample_count = json_val
            .get("cached")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(TestIpIntelResult {
            ok: true,
            mode: "sidecar".into(),
            sidecar_url: Some(clean_url),
            cached_sample_count: Some(cached_sample_count),
            latency_ms: (now_ms() - started).max(0),
            tables_found: Vec::new(),
            cache_count: None,
            reputation_count: None,
            events_count: None,
            warning: None,
        })
    }

    pub async fn lookup_ips(
        &self,
        cfg: &IpIntelConfig,
        ips: &[String],
    ) -> HashMap<String, IpIntelSummary> {
        if !cfg.enabled {
            return HashMap::new();
        }

        let mut unique_ips = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in ips {
            if let Some(norm) = normalize_lookup_ip(raw)
                && seen.insert(norm.clone())
            {
                unique_ips.push(norm);
            }
        }
        if unique_ips.is_empty() {
            return HashMap::new();
        }

        let now = now_ms();
        let mut results = HashMap::new();
        let mut misses = Vec::new();
        {
            let cache = self.cache.read().await;
            for ip in &unique_ips {
                if let Some((expires_at, entry)) = cache.get(ip)
                    && *expires_at > now
                {
                    if entry.found {
                        results.insert(ip.clone(), entry.clone());
                    }
                    continue;
                }
                misses.push(ip.clone());
            }
        }

        if misses.is_empty() || !cfg.is_configured() {
            return results;
        }

        let is_postgres = cfg.mode.trim().eq_ignore_ascii_case("postgres");
        let timeout_dur = Duration::from_secs(cfg.query_timeout_sec.clamp(1, 30));
        let fetch_res = if is_postgres {
            tokio::time::timeout(timeout_dur, self.query_pg_batch(cfg, &misses)).await
        } else {
            tokio::time::timeout(timeout_dur, self.query_sidecar_batch(cfg, &misses)).await
        };

        match fetch_res {
            Ok(Ok(fetched)) => {
                let found_ttl_ms = (cfg.cache_ttl_sec.clamp(10, 3600) as i64) * 1000;
                let miss_ttl_ms = (cfg.cache_ttl_sec.clamp(10, 60) as i64) * 1000;
                let mut cache = self.cache.write().await;
                if cache.len() > MAX_INTEL_CACHE_ENTRIES {
                    cache.retain(|_, (exp, _)| *exp > now);
                }
                for ip in &misses {
                    if let Some(summary) = fetched.get(ip) {
                        cache.insert(ip.clone(), (now + found_ttl_ms, summary.clone()));
                        if summary.found {
                            results.insert(ip.clone(), summary.clone());
                        }
                    } else {
                        cache.insert(
                            ip.clone(),
                            (now + miss_ttl_ms, empty_unknown_summary(ip)),
                        );
                    }
                }
            }
            Ok(Err(err)) => {
                let target = if is_postgres {
                    cfg.pg_host.as_str()
                } else {
                    cfg.sidecar_url.as_str()
                };
                tracing::warn!("IP Intel lookup fail-open ({target}): {err}");
            }
            Err(_) => {
                tracing::warn!(
                    "IP Intel lookup timeout ({}s) — fail-open",
                    cfg.query_timeout_sec.clamp(1, 30)
                );
            }
        }

        results
    }

    async fn query_sidecar_batch(
        &self,
        cfg: &IpIntelConfig,
        ips: &[String],
    ) -> Result<HashMap<String, IpIntelSummary>, String> {
        let clean_url = cfg.sidecar_url.trim().trim_end_matches('/');
        if clean_url.is_empty() {
            return Ok(HashMap::new());
        }
        let timeout_ms = cfg.query_timeout_sec.clamp(1, 30) * 1000;
        let mut raw_docs: HashMap<String, Value> = HashMap::new();

        for chunk in ips.chunks(SIDECAR_LOOKUP_CHUNK_SIZE) {
            let mut parsed = url::Url::parse(clean_url)
                .map_err(|e| format!("URL Neuropetra Sidecar tidak valid: {e}"))?;
            let base_path = parsed.path().trim_end_matches('/');
            parsed.set_path(&format!("{base_path}/ip-intel"));
            parsed
                .query_pairs_mut()
                .append_pair("ips", &chunk.join(","));

            let (_, resp_json, _) = request_json(
                parsed.as_str(),
                reqwest::Method::GET,
                None,
                true,
                timeout_ms,
                None,
            )
            .await
            .map_err(|e| e.message)?;

            if let Some(cached_map) = resp_json
                .as_ref()
                .and_then(|j| j.get("cached"))
                .and_then(Value::as_object)
            {
                for (ip_key, doc) in cached_map {
                    let norm_key = normalize_lookup_ip(ip_key)
                        .unwrap_or_else(|| ip_key.trim().to_owned());
                    if !norm_key.is_empty() && is_usable_sidecar_cache(doc) {
                        raw_docs.insert(norm_key, doc.clone());
                    }
                }
            }
        }

        let mut peers_by_prefix: HashMap<String, Vec<String>> = HashMap::new();
        for ip in raw_docs.keys() {
            if let Some((prefix, _)) = ipv4_prefix24(ip) {
                peers_by_prefix.entry(prefix).or_default().push(ip.clone());
            }
        }

        let mut out = HashMap::new();
        for (ip, doc) in &raw_docs {
            let related = ipv4_prefix24(ip)
                .and_then(|(prefix, _)| peers_by_prefix.get(&prefix))
                .map(|list| {
                    list.iter()
                        .filter(|other| other.as_str() != ip)
                        .take(20)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                ip.clone(),
                parse_ip_intel_record_with_source(
                    ip,
                    Some(doc),
                    None,
                    BTreeMap::new(),
                    related,
                    "neuropetra_sidecar",
                ),
            );
        }

        Ok(out)
    }

    async fn get_or_init_pool(
        &self,
        cfg: &IpIntelConfig,
    ) -> Result<(PgPool, DetectedSchema), String> {
        let fp = config_fingerprint(cfg);
        {
            let guard = self.pool_state.read().await;
            if let Some(ref cached) = *guard
                && cached.fingerprint == fp
            {
                return Ok((cached.pool.clone(), cached.schema.clone()));
            }
        }

        let pool = connect_pg_pool(cfg).await?;
        let schema = detect_schema(&pool).await?;
        let mut guard = self.pool_state.write().await;
        *guard = Some(CachedPool {
            fingerprint: fp,
            pool: pool.clone(),
            schema: schema.clone(),
        });
        Ok((pool, schema))
    }

    async fn query_pg_batch(
        &self,
        cfg: &IpIntelConfig,
        ips: &[String],
    ) -> Result<HashMap<String, IpIntelSummary>, String> {
        let (pool, schema) = self.get_or_init_pool(cfg).await?;
        if schema.cache.is_none() && schema.reputation.is_none() && schema.events.is_none() {
            return Ok(HashMap::new());
        }

        let mut cache_docs: HashMap<String, Value> = HashMap::new();
        let mut rep_docs: HashMap<String, Value> = HashMap::new();
        let mut outcomes_by_ip: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
        let mut related_by_prefix: HashMap<String, Vec<String>> = HashMap::new();

        for chunk in ips.chunks(DB_LOOKUP_CHUNK_SIZE) {
            let chunk_vec: Vec<String> = chunk.to_vec();

            if let Some(ref spec) = schema.cache {
                let rows = sqlx::query(spec.lookup_sql)
                    .bind(&chunk_vec)
                    .fetch_all(&pool)
                    .await
                    .map_err(|e| format!("ip_intel_cache query error: {e}"))?;
                for row in rows {
                    if let (Ok(k), Ok(v)) = (
                        row.try_get::<String, _>("ip_key"),
                        row.try_get::<Value, _>("doc"),
                    ) {
                        cache_docs.insert(k.trim().to_owned(), v);
                    }
                }
            }

            if let Some(ref spec) = schema.reputation {
                let rows = sqlx::query(spec.lookup_sql)
                    .bind(&chunk_vec)
                    .fetch_all(&pool)
                    .await
                    .map_err(|e| format!("ip_intel_reputation query error: {e}"))?;
                for row in rows {
                    if let (Ok(k), Ok(v)) = (
                        row.try_get::<String, _>("ip_key"),
                        row.try_get::<Value, _>("doc"),
                    ) {
                        rep_docs.insert(k.trim().to_owned(), v);
                    }
                }
            }

            if let Some(ref spec) = schema.events
                && let Some(outcome_sql) = spec.outcome_sql
            {
                let rows = sqlx::query(outcome_sql)
                    .bind(&chunk_vec)
                    .fetch_all(&pool)
                    .await
                    .map_err(|e| format!("ip_intel_events query error: {e}"))?;
                for row in rows {
                    if let (Ok(k), Ok(outcome_val), Ok(cnt)) = (
                        row.try_get::<String, _>("ip_key"),
                        row.try_get::<String, _>("outcome_val"),
                        row.try_get::<i64, _>("cnt"),
                    ) {
                        *outcomes_by_ip
                            .entry(k.trim().to_owned())
                            .or_default()
                            .entry(outcome_val)
                            .or_insert(0) += cnt;
                    }
                }
            }
        }

        if let Some(ref spec) = schema.cache
            && let Some(prefix_sql) = spec.prefix_sql
        {
            let mut prefix_patterns = Vec::new();
            let mut seen_prefixes = BTreeSet::new();
            for ip in ips {
                if let Some((prefix, _)) = ipv4_prefix24(ip)
                    && seen_prefixes.insert(prefix.clone())
                {
                    prefix_patterns.push(format!("{prefix}.%"));
                }
            }
            if !prefix_patterns.is_empty()
                && let Ok(rows) = sqlx::query(prefix_sql)
                    .bind(&prefix_patterns)
                    .fetch_all(&pool)
                    .await
            {
                for row in rows {
                    if let Ok(found_ip) = row.try_get::<String, _>("ip_key") {
                        let clean = found_ip.trim().to_owned();
                        if let Some((prefix, _)) = ipv4_prefix24(&clean) {
                            related_by_prefix.entry(prefix).or_default().push(clean);
                        }
                    }
                }
            }
        }

        let mut out = HashMap::new();
        for ip in ips {
            let cache_doc = cache_docs.get(ip);
            let rep_doc = rep_docs.get(ip);
            let outcomes = outcomes_by_ip.remove(ip).unwrap_or_default();
            if cache_doc.is_none() && rep_doc.is_none() && outcomes.is_empty() {
                continue;
            }
            let related = ipv4_prefix24(ip)
                .and_then(|(prefix, _)| related_by_prefix.get(&prefix))
                .map(|list| {
                    list.iter()
                        .filter(|other| other.as_str() != ip)
                        .take(20)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                ip.clone(),
                parse_ip_intel_record(ip, cache_doc, rep_doc, outcomes, related),
            );
        }

        Ok(out)
    }
}

fn validate_pg_config(cfg: &IpIntelConfig) -> Result<(), AppError> {
    if cfg.pg_host.trim().is_empty() {
        return Err(AppError::bad_request("Host PostgreSQL IP Intel wajib diisi."));
    }
    if cfg.pg_database.trim().is_empty() {
        return Err(AppError::bad_request("Nama Database PostgreSQL IP Intel wajib diisi."));
    }
    if cfg.pg_user.trim().is_empty() {
        return Err(AppError::bad_request("Username PostgreSQL IP Intel wajib diisi."));
    }
    Ok(())
}

fn config_fingerprint(cfg: &IpIntelConfig) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        cfg.pg_host.trim(),
        cfg.pg_port,
        cfg.pg_database.trim(),
        cfg.pg_user.trim(),
        cfg.pg_password,
        cfg.pg_ssl_mode.trim().to_ascii_lowercase(),
        cfg.query_timeout_sec
    )
}

async fn connect_pg_pool(cfg: &IpIntelConfig) -> Result<PgPool, String> {
    let ssl_mode = match cfg.pg_ssl_mode.trim().to_ascii_lowercase().as_str() {
        "require" => PgSslMode::Require,
        "prefer" => PgSslMode::Prefer,
        _ => PgSslMode::Disable,
    };
    let mut opts = PgConnectOptions::new()
        .host(cfg.pg_host.trim())
        .port(if cfg.pg_port == 0 { 5433 } else { cfg.pg_port })
        .database(cfg.pg_database.trim())
        .username(cfg.pg_user.trim())
        .ssl_mode(ssl_mode);
    if !cfg.pg_password.is_empty() {
        opts = opts.password(&cfg.pg_password);
    }

    let timeout = Duration::from_secs(cfg.query_timeout_sec.clamp(1, 30));
    PgPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(timeout)
        .idle_timeout(Duration::from_secs(60))
        .connect_with(opts)
        .await
        .map_err(|e| format!("Gagal terhubung ke PostgreSQL IP Intel: {e}"))
}

async fn count_table_rows(pool: &PgPool, sql: &'static str) -> Option<i64> {
    sqlx::query_scalar::<_, i64>(sql).fetch_one(pool).await.ok()
}

fn static_table_spec(
    table_name: &'static str,
    col: &str,
    data_type: &str,
    has_outcome: bool,
) -> Option<TableSpec> {
    let is_inet = matches!(
        data_type.trim().to_ascii_lowercase().as_str(),
        "inet" | "cidr"
    );
    match (table_name, col, is_inet) {
        ("ip_intel_cache", "ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(ip) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE host(ip) = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT host(ip) AS ip_key FROM ip_intel_cache WHERE host(ip) LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT ip::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE ip::text = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT ip::text AS ip_key FROM ip_intel_cache WHERE ip::text LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "ip_address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(ip_address) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE host(ip_address) = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT host(ip_address) AS ip_key FROM ip_intel_cache WHERE host(ip_address) LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "ip_address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT ip_address::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE ip_address::text = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT ip_address::text AS ip_key FROM ip_intel_cache WHERE ip_address::text LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "src_ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(src_ip) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE host(src_ip) = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT host(src_ip) AS ip_key FROM ip_intel_cache WHERE host(src_ip) LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "src_ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT src_ip::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE src_ip::text = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT src_ip::text AS ip_key FROM ip_intel_cache WHERE src_ip::text LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(address) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE host(address) = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT host(address) AS ip_key FROM ip_intel_cache WHERE host(address) LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_cache", "address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT address::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_cache t WHERE address::text = ANY($1)",
            prefix_sql: Some("SELECT DISTINCT address::text AS ip_key FROM ip_intel_cache WHERE address::text LIKE ANY($1) LIMIT 200"),
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(ip) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE host(ip) = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT ip::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE ip::text = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "ip_address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(ip_address) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE host(ip_address) = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "ip_address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT ip_address::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE ip_address::text = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "src_ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(src_ip) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE host(src_ip) = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "src_ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT src_ip::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE src_ip::text = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT host(address) AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE host(address) = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_reputation", "address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "SELECT address::text AS ip_key, to_jsonb(t) AS doc FROM ip_intel_reputation t WHERE address::text = ANY($1)",
            prefix_sql: None,
            outcome_sql: None,
        }),
        ("ip_intel_events", "ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT host(ip) AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE host(ip) = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT ip::text AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE ip::text = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "ip_address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT host(ip_address) AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE host(ip_address) = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "ip_address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT ip_address::text AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE ip_address::text = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "src_ip", true) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT host(src_ip) AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE host(src_ip) = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "src_ip", false) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT src_ip::text AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE src_ip::text = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "address", true) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT host(address) AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE host(address) = ANY($1) GROUP BY 1, 2"),
        }),
        ("ip_intel_events", "address", false) => Some(TableSpec {
            table_name,
            lookup_sql: "",
            prefix_sql: None,
            outcome_sql: has_outcome.then_some("SELECT address::text AS ip_key, COALESCE(NULLIF(LOWER(TRIM(outcome::text)), ''), 'unknown') AS outcome_val, COUNT(*)::bigint AS cnt FROM ip_intel_events WHERE address::text = ANY($1) GROUP BY 1, 2"),
        }),
        _ => None,
    }
}

async fn detect_schema(pool: &PgPool) -> Result<DetectedSchema, String> {
    let rows = sqlx::query(
        "SELECT table_name, column_name, data_type
         FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name IN ('ip_intel_cache', 'ip_intel_reputation', 'ip_intel_events')",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("information_schema query failed: {e}"))?;

    let mut cols_by_table: HashMap<String, HashMap<String, String>> = HashMap::new();
    for row in rows {
        let tname: String = row.try_get("table_name").unwrap_or_default();
        let cname: String = row.try_get("column_name").unwrap_or_default();
        let dtype: String = row.try_get("data_type").unwrap_or_default();
        cols_by_table
            .entry(tname)
            .or_default()
            .insert(cname, dtype);
    }

    let resolve_spec = |table_name: &'static str| -> Option<TableSpec> {
        let cols = cols_by_table.get(table_name)?;
        let has_outcome = cols.contains_key("outcome");
        for cand in IP_COLUMN_CANDIDATES {
            if let Some(dtype) = cols.get(*cand)
                && let Some(spec) = static_table_spec(table_name, cand, dtype, has_outcome)
            {
                return Some(spec);
            }
        }
        None
    };

    Ok(DetectedSchema {
        cache: resolve_spec("ip_intel_cache"),
        reputation: resolve_spec("ip_intel_reputation"),
        events: resolve_spec("ip_intel_events"),
    })
}

fn empty_unknown_summary(ip: &str) -> IpIntelSummary {
    IpIntelSummary {
        ip: ip.to_owned(),
        found: false,
        verdict: "Unknown".into(),
        composite_score: 0,
        abuse_score: None,
        vt_malicious: None,
        country_code: None,
        isp: None,
        asn: None,
        total_alert_count: 0,
        first_seen: None,
        last_seen: None,
        attack_types: Vec::new(),
        mitre_tactics: Vec::new(),
        target_hosts: Vec::new(),
        endpoints_targeted: Vec::new(),
        http_methods_used: Vec::new(),
        has_critical_outcome: false,
        outcome_counts: BTreeMap::new(),
        subnet24: compute_subnet24(ip),
        related_ips: Vec::new(),
        reputation_source: None,
        reputation_checked_at: None,
        source: "neuropetra_sidecar".into(),
    }
}

pub fn is_private_or_local_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

pub fn normalize_lookup_ip(raw: &str) -> Option<String> {
    let mut s = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'))
        .trim()
        .to_owned();
    if s.is_empty() {
        return None;
    }

    if s.starts_with('[')
        && let Some(end_idx) = s.find(']')
    {
        s = s[1..end_idx].to_owned();
    } else if s.matches(':').count() == 1
        && let Some((host, port)) = s.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && host.contains('.')
    {
        s = host.to_owned();
    }

    if let Some(mapped) = s
        .strip_prefix("::ffff:")
        .or_else(|| s.strip_prefix("::FFFF:"))
    {
        s = mapped.to_owned();
    }

    let addr = IpAddr::from_str(s.trim()).ok()?;
    if is_private_or_local_ip(addr) {
        return None;
    }
    if let IpAddr::V4(v4) = addr {
        let o = v4.octets();
        if o[2] == 0 && o[3] == 0 {
            return None;
        }
    }
    Some(addr.to_string())
}

fn is_placeholder_text(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.contains("pending batch query")
        || lower.contains("external network")
        || lower == "n/a"
        || lower == "unknown"
}

fn clean_intel_str(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !is_placeholder_text(s))
}

fn is_usable_sidecar_cache(doc: &Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    let isp_raw = obj
        .get("isp")
        .and_then(Value::as_str)
        .unwrap_or("");
    let geo_isp = obj
        .get("geo_json")
        .or_else(|| obj.get("geoJson"))
        .and_then(|g| g.get("isp"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let combined = format!("{isp_raw} {geo_isp}");
    let placeholder = combined.to_ascii_lowercase().contains("pending batch query")
        || combined.to_ascii_lowercase().contains("external network");

    let has_rep_json = obj
        .get("reputation_json")
        .or_else(|| obj.get("reputationJson"))
        .is_some_and(Value::is_object);
    if placeholder && !has_rep_json {
        return false;
    }

    let rep_src = obj
        .get("reputation_source")
        .or_else(|| obj.get("reputationSource"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_abuse_score = obj
        .get("abuse_score")
        .or_else(|| obj.get("abuseScore"))
        .is_some_and(|v| !v.is_null());
    let has_vt = obj
        .get("vt_malicious")
        .or_else(|| obj.get("vtMalicious"))
        .is_some_and(|v| !v.is_null());

    if rep_src == "abuseipdb" && (has_rep_json || has_abuse_score) {
        return true;
    }
    if rep_src == "virustotal" && (has_rep_json || has_vt) {
        return true;
    }
    if rep_src == "cdn_edge" {
        return true;
    }

    has_rep_json
        || has_abuse_score
        || has_vt
        || obj
            .get("composite_score")
            .or_else(|| obj.get("compositeScore"))
            .or_else(|| obj.get("risk_score"))
            .or_else(|| obj.get("riskScore"))
            .is_some_and(|v| !v.is_null())
        || (!placeholder
            && obj
                .get("total_alert_count")
                .or_else(|| obj.get("totalAlertCount"))
                .and_then(Value::as_i64)
                .is_some_and(|n| n > 0))
}

fn ipv4_prefix24(ip: &str) -> Option<(String, String)> {
    let v4 = Ipv4Addr::from_str(ip.trim()).ok()?;
    let o = v4.octets();
    let prefix = format!("{}.{}.{}", o[0], o[1], o[2]);
    let cidr = format!("{prefix}.0/24");
    Some((prefix, cidr))
}

pub fn compute_subnet24(ip: &str) -> Option<String> {
    ipv4_prefix24(ip).map(|(_, cidr)| cidr)
}

pub fn compute_composite_score_and_verdict(
    abuse_score: Option<i64>,
    vt_malicious: Option<i64>,
    total_alerts: i64,
    has_critical_outcome: bool,
    found: bool,
) -> (i64, String) {
    let abuse_pts = abuse_score.map(|s| (s.clamp(0, 100) * 45) / 100).unwrap_or(0);
    let vt_pts = vt_malicious.map(|v| (v.clamp(0, 10) * 35) / 10).unwrap_or(0);
    let alert_pts = if total_alerts >= 100 {
        20
    } else if total_alerts >= 20 {
        14
    } else if total_alerts >= 5 {
        8
    } else if total_alerts >= 1 {
        4
    } else {
        0
    };
    let crit_pts = if has_critical_outcome { 35 } else { 0 };
    let score = (abuse_pts + vt_pts + alert_pts + crit_pts).clamp(0, 100);
    let verdict = if score >= 75 {
        "Malicious".into()
    } else if score >= 40 {
        "Suspicious".into()
    } else if score > 0 || found {
        "Low risk".into()
    } else {
        "Unknown".into()
    };
    (score, verdict)
}

fn pick_str(docs: &[Option<&Value>], keys: &[&str]) -> Option<String> {
    for doc_opt in docs {
        let Some(Value::Object(map)) = doc_opt else {
            continue;
        };
        for &k in keys {
            if let Some(val) = map.get(k) {
                match val {
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            return Some(t.to_owned());
                        }
                    }
                    Value::Number(n) => return Some(n.to_string()),
                    _ => {}
                }
            }
        }
    }
    None
}

fn pick_i64(docs: &[Option<&Value>], keys: &[&str]) -> Option<i64> {
    for doc_opt in docs {
        let Some(Value::Object(map)) = doc_opt else {
            continue;
        };
        for &k in keys {
            if let Some(val) = map.get(k) {
                if let Some(n) = val.as_i64() {
                    return Some(n);
                }
                if let Some(n) = val.as_f64() {
                    return Some(n.round() as i64);
                }
                if let Some(s) = val.as_str()
                    && let Ok(parsed) = s.trim().parse::<i64>()
                {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

fn pick_bool(docs: &[Option<&Value>], keys: &[&str]) -> Option<bool> {
    for doc_opt in docs {
        let Some(Value::Object(map)) = doc_opt else {
            continue;
        };
        for &k in keys {
            if let Some(val) = map.get(k)
                && let Some(b) = val.as_bool()
            {
                return Some(b);
            }
        }
    }
    None
}

fn pick_str_list(docs: &[Option<&Value>], keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for doc_opt in docs {
        let Some(Value::Object(map)) = doc_opt else {
            continue;
        };
        for &k in keys {
            let Some(val) = map.get(k) else {
                continue;
            };
            match val {
                Value::Array(arr) => {
                    for item in arr {
                        let text = item
                            .as_str()
                            .map(str::trim)
                            .map(ToOwned::to_owned)
                            .or_else(|| {
                                item.get("name")
                                    .or_else(|| item.get("technique"))
                                    .or_else(|| item.get("tactic"))
                                    .and_then(Value::as_str)
                                    .map(|s| s.trim().to_owned())
                            })
                            .unwrap_or_default();
                        if !text.is_empty() && seen.insert(text.clone()) {
                            out.push(text);
                        }
                    }
                }
                Value::Object(obj) => {
                    for key in obj.keys() {
                        let t = key.trim();
                        if !t.is_empty() && seen.insert(t.to_owned()) {
                            out.push(t.to_owned());
                        }
                    }
                }
                Value::String(s) => {
                    for part in s.split(',') {
                        let t = part.trim();
                        if !t.is_empty() && seen.insert(t.to_owned()) {
                            out.push(t.to_owned());
                        }
                    }
                }
                _ => {}
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    out
}

pub fn parse_ip_intel_record(
    ip: &str,
    cache_doc: Option<&Value>,
    rep_doc: Option<&Value>,
    outcome_counts: BTreeMap<String, i64>,
    related_ips: Vec<String>,
) -> IpIntelSummary {
    parse_ip_intel_record_with_source(
        ip,
        cache_doc,
        rep_doc,
        outcome_counts,
        related_ips,
        "neuropetra_pg",
    )
}

pub fn parse_ip_intel_record_with_source(
    ip: &str,
    cache_doc: Option<&Value>,
    rep_doc: Option<&Value>,
    outcome_counts: BTreeMap<String, i64>,
    related_ips: Vec<String>,
    source_label: &str,
) -> IpIntelSummary {
    let cache_geo = cache_doc.and_then(|d| d.get("geo_json").or_else(|| d.get("geoJson")));
    let rep_nested = rep_doc.and_then(|d| d.get("reputation_json").or_else(|| d.get("reputationJson")));
    let rep_cache_nested = cache_doc.and_then(|d| d.get("reputation_json").or_else(|| d.get("reputationJson")));
    let vt_stats_from_cache = rep_cache_nested.and_then(|r| {
        r.pointer("/attributes/last_analysis_stats")
            .or_else(|| r.get("last_analysis_stats"))
    });
    let vt_stats_from_rep = rep_nested
        .or(rep_doc)
        .and_then(|r| {
            r.pointer("/attributes/last_analysis_stats")
                .or_else(|| r.get("last_analysis_stats"))
        });
    let docs = [cache_doc, rep_doc, cache_geo, rep_nested, rep_cache_nested];

    let found = cache_doc.is_some() || rep_doc.is_some() || !outcome_counts.is_empty();
    let reputation_source = pick_str(&docs, &["reputation_source", "reputationSource"]);
    let abuse_score = pick_i64(
        &docs,
        &[
            "abuse_score",
            "abuseScore",
            "abuse_confidence_score",
            "abuseConfidenceScore",
        ],
    );
    let vt_malicious = pick_i64(
        &docs,
        &["vt_malicious", "vtMalicious", "malicious_count"],
    )
    .or_else(|| pick_i64(&[vt_stats_from_cache, vt_stats_from_rep], &["malicious"]));
    let event_total: i64 = outcome_counts.values().sum();
    let total_alert_count = pick_i64(
        &docs,
        &[
            "total_alert_count",
            "totalAlertCount",
            "alert_count",
            "event_count",
        ],
    )
    .unwrap_or(event_total)
    .max(event_total);

    let db_has_critical = pick_bool(&docs, &["has_critical_outcome", "hasCriticalOutcome"]);
    let outcome_has_critical = outcome_counts.iter().any(|(k, v)| {
        *v > 0 && matches!(k.trim().to_ascii_lowercase().as_str(), "success" | "allowed")
    });
    let has_critical_outcome = db_has_critical.unwrap_or(false) || outcome_has_critical;

    let is_pure_cdn_edge = reputation_source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("cdn_edge"))
        && abuse_score.is_none()
        && vt_malicious.unwrap_or(0) == 0
        && !has_critical_outcome;

    let (mut composite_score, mut verdict) = if is_pure_cdn_edge {
        (0, "CDN Edge".to_owned())
    } else {
        compute_composite_score_and_verdict(
            abuse_score,
            vt_malicious,
            total_alert_count,
            has_critical_outcome,
            found,
        )
    };

    if !is_pure_cdn_edge {
        if let Some(db_score) = pick_i64(
            &docs,
            &["composite_score", "compositeScore", "risk_score", "riskScore"],
        ) {
            composite_score = db_score.clamp(0, 100);
            if outcome_has_critical && db_has_critical != Some(true) {
                composite_score = (composite_score + 35).min(100);
            }
            verdict = pick_str(&docs, &["verdict"]).unwrap_or_else(|| {
                if composite_score >= 75 {
                    "Malicious".into()
                } else if composite_score >= 40 {
                    "Suspicious".into()
                } else if composite_score > 0 || found {
                    "Low risk".into()
                } else {
                    "Unknown".into()
                }
            });
        } else if let Some(db_verdict) = pick_str(&docs, &["verdict"]) {
            verdict = db_verdict;
        }
    }

    let mut merged_related = Vec::new();
    let mut seen_rel = BTreeSet::new();
    for r in related_ips.into_iter().chain(pick_str_list(&docs, &["related_ips", "relatedIps"])) {
        let t = r.trim();
        if !t.is_empty() && t != ip && seen_rel.insert(t.to_owned()) {
            merged_related.push(t.to_owned());
        }
    }

    IpIntelSummary {
        ip: ip.to_owned(),
        found,
        verdict,
        composite_score,
        abuse_score,
        vt_malicious,
        country_code: clean_intel_str(pick_str(
            &docs,
            &["country_code", "countryCode", "country", "country_iso"],
        )),
        isp: clean_intel_str(pick_str(
            &docs,
            &["isp", "isp_name", "org", "organization"],
        )),
        asn: clean_intel_str(pick_str(&docs, &["asn", "as_number", "asn_name", "as"])),
        total_alert_count,
        first_seen: pick_str(&docs, &["first_seen", "firstSeen"]),
        last_seen: pick_str(&docs, &["last_seen", "lastSeen"]),
        attack_types: pick_str_list(&docs, &["attack_types", "attackTypes"]),
        mitre_tactics: pick_str_list(
            &docs,
            &["mitre_tactics", "mitreTactics", "mitre", "mitre_techniques"],
        ),
        target_hosts: pick_str_list(&docs, &["target_hosts", "targetHosts"]),
        endpoints_targeted: pick_str_list(&docs, &["endpoints_targeted", "endpointsTargeted"]),
        http_methods_used: pick_str_list(&docs, &["http_methods_used", "httpMethodsUsed"]),
        has_critical_outcome,
        outcome_counts,
        subnet24: pick_str(&docs, &["subnet24"]).or_else(|| compute_subnet24(ip)),
        related_ips: merged_related,
        reputation_source,
        reputation_checked_at: pick_str(
            &docs,
            &["reputation_checked_at", "reputationCheckedAt"],
        ),
        source: source_label.to_owned(),
    }
}

pub fn format_ip_intel_handoff_markdown(items: &[IpIntelSummary]) -> Option<String> {
    if items.is_empty() {
        return None;
    }

    let mut lines = vec![
        "### Ringkasan IP Intel (Local Neuropetra)".to_owned(),
        "| IP | Verdict | Score | Abuse / VT | CC · ISP · ASN | Alerts | Critical Outcome | Subnet /24 & Related |".to_owned(),
        "| --- | --- | ---: | --- | --- | ---: | --- | --- |".to_owned(),
    ];

    for item in items {
        let abuse_vt = format!(
            "Abuse: {} / VT: {}",
            item.abuse_score
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".into()),
            item.vt_malicious
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".into())
        );
        let origin_parts: Vec<String> = [
            item.country_code.as_deref(),
            item.isp.as_deref(),
            item.asn.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('|', "/"))
        .collect();
        let origin = if origin_parts.is_empty() {
            "—".to_owned()
        } else {
            origin_parts.join(" · ")
        };
        let crit = if item.has_critical_outcome {
            "YA (success/allowed)"
        } else {
            "Tidak"
        };
        let subnet_info = match (item.subnet24.as_deref(), item.related_ips.len()) {
            (Some(s), n) if n > 0 => format!("{s} ({n} related)"),
            (Some(s), _) => s.to_owned(),
            (None, n) if n > 0 => format!("{n} related"),
            _ => "—".to_owned(),
        };

        lines.push(format!(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            item.ip.replace('|', ""),
            item.verdict.replace('|', "/"),
            item.composite_score,
            abuse_vt,
            origin,
            item.total_alert_count,
            crit,
            subnet_info,
        ));
    }

    let mut notes = Vec::new();
    for item in items {
        let mut detail = Vec::new();
        if !item.attack_types.is_empty() {
            detail.push(format!(
                "Vektor: {}",
                item.attack_types
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !item.mitre_tactics.is_empty() {
            detail.push(format!(
                "MITRE: {}",
                item.mitre_tactics
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !item.target_hosts.is_empty() {
            detail.push(format!(
                "Target Hosts ({}): {}",
                item.target_hosts.len(),
                item.target_hosts
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !detail.is_empty() {
            notes.push(format!("- **{}**: {}", item.ip, detail.join(" · ")));
        }
    }
    if !notes.is_empty() {
        lines.push(String::new());
        lines.extend(notes);
    }

    Some(lines.join("\n"))
}
