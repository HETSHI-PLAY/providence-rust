use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use url::Url;

use crate::services::exclusions::{extract_src_ip, json_scalar_string, json_str};
use crate::services::ip_intel_client::normalize_lookup_ip;
use crate::services::triage::models::{AppError, PreScoringConfig, now_ms};

const MAX_MISP_CACHE_ENTRIES: usize = 10_000;
const MISP_LOOKUP_CHUNK_SIZE: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MispIocHit {
    pub value: String,
    pub ioc_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestMispResult {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub latency_ms: i64,
}

#[derive(Clone)]
struct CachedMispEntry {
    hit: Option<MispIocHit>,
    expires_at_ms: i64,
}

#[derive(Clone)]
pub struct MispClient {
    cache: Arc<RwLock<HashMap<String, CachedMispEntry>>>,
}

impl Default for MispClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MispClient {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn clear_cache(&self) {
        self.cache.write().await.clear();
    }

    fn build_http_client(allow_self_signed: bool, timeout_sec: u64) -> Result<Client, AppError> {
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(timeout_sec.clamp(2, 30)));
        if allow_self_signed {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder
            .build()
            .map_err(|err| AppError::with_status(500, format!("Gagal membuat HTTP client MISP: {err}")))
    }

    pub async fn test_connection(&self, cfg: &PreScoringConfig) -> Result<TestMispResult, AppError> {
        let base_url = cfg.misp_url.trim().trim_end_matches('/');
        if base_url.is_empty() {
            return Err(AppError::bad_request("URL server MISP wajib diisi."));
        }
        let parsed = Url::parse(base_url)
            .map_err(|_| AppError::bad_request("URL server MISP tidak valid."))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::bad_request("URL server MISP harus http atau https."));
        }
        let api_key = cfg.misp_api_key.trim();
        if api_key.is_empty() {
            return Err(AppError::bad_request("MISP API Key wajib diisi."));
        }

        let started = now_ms();
        let client = Self::build_http_client(cfg.misp_allow_self_signed, 8)?;
        let version_url = format!("{base_url}/servers/getVersion");
        let resp = client
            .get(&version_url)
            .header("Authorization", api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|err| {
                AppError::with_status(502, format!("Gagal terhubung ke MISP: {err}"))
            })?;

        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 401 || status == 403 {
            return Err(AppError::with_status(
                401,
                "Autentikasi MISP ditolak (periksa API Key).",
            ));
        }
        if status >= 400 {
            return Err(AppError::with_status(
                502,
                format!("MISP merespons HTTP {status}: {}", text.chars().take(180).collect::<String>()),
            ));
        }

        let parsed_json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let version = parsed_json
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        Ok(TestMispResult {
            ok: true,
            message: match &version {
                Some(v) => format!("Terhubung ke MISP v{v}."),
                None => "Terhubung ke API MISP.".into(),
            },
            version,
            latency_ms: (now_ms() - started).max(0),
        })
    }

    pub async fn lookup_iocs(
        &self,
        cfg: &PreScoringConfig,
        iocs: &[String],
    ) -> HashMap<String, MispIocHit> {
        let mut out = HashMap::new();
        if !cfg.misp_enabled {
            return out;
        }
        let base_url = cfg.misp_url.trim().trim_end_matches('/');
        let api_key = cfg.misp_api_key.trim();
        if base_url.is_empty() || api_key.is_empty() || iocs.is_empty() {
            return out;
        }

        let mut unique = Vec::new();
        let mut seen = HashSet::new();
        for raw in iocs {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                unique.push(norm);
            }
        }
        if unique.is_empty() {
            return out;
        }

        let now = now_ms();
        let mut misses = Vec::new();
        {
            let guard = self.cache.read().await;
            for item in &unique {
                if let Some(entry) = guard.get(item)
                    && entry.expires_at_ms > now
                {
                    if let Some(ref hit) = entry.hit {
                        out.insert(item.clone(), hit.clone());
                    }
                    continue;
                }
                misses.push(item.clone());
            }
        }

        if misses.is_empty() {
            return out;
        }

        let client = match Self::build_http_client(cfg.misp_allow_self_signed, 8) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to build MISP client");
                return out;
            }
        };

        let ttl_ms = (cfg.misp_cache_ttl_sec.max(30) as i64) * 1000;
        let search_url = format!("{base_url}/attributes/restSearch");

        for chunk in misses.chunks(MISP_LOOKUP_CHUNK_SIZE) {
            let payload = json!({
                "value": chunk,
                "enforceWarninglist": true,
                "limit": 500
            });
            let resp = match client
                .post(&search_url)
                .header("Authorization", api_key)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .json(&payload)
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(error = %err, "MISP lookup failed (fail-open)");
                    break;
                }
            };
            if !resp.status().is_success() {
                tracing::warn!(status = resp.status().as_u16(), "MISP search returned error status");
                break;
            }
            let body: Value = match resp.json().await {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(error = %err, "MISP search returned invalid JSON");
                    break;
                }
            };

            let mut chunk_hits: HashMap<String, MispIocHit> = HashMap::new();
            if let Some(attrs) = body
                .get("response")
                .and_then(|r| r.get("Attribute"))
                .and_then(Value::as_array)
            {
                for attr in attrs {
                    let val = attr
                        .get("value")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if val.is_empty() {
                        continue;
                    }
                    let ioc_type = attr
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("attribute")
                        .to_owned();
                    let event_id = json_scalar_string(attr, &["event_id"]).filter(|s| !s.is_empty());
                    let category = attr
                        .get("category")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let hit = MispIocHit {
                        value: val.clone(),
                        ioc_type,
                        event_id,
                        category,
                    };
                    chunk_hits.entry(val).or_insert(hit);
                }
            }

            let expires_at_ms = now_ms() + ttl_ms;
            let mut cache_w = self.cache.write().await;
            if cache_w.len() + chunk.len() > MAX_MISP_CACHE_ENTRIES {
                cache_w.clear();
            }
            for item in chunk {
                let hit_opt = chunk_hits.remove(item);
                if let Some(ref hit) = hit_opt {
                    out.insert(item.clone(), hit.clone());
                }
                cache_w.insert(
                    item.clone(),
                    CachedMispEntry {
                        hit: hit_opt,
                        expires_at_ms,
                    },
                );
            }
        }

        out
    }
}

fn is_hex_hash(s: &str) -> bool {
    let trimmed = s.trim();
    matches!(trimmed.len(), 32 | 40 | 64) && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_valid_domain_ioc(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || !h.contains('.') || h.len() > 253 {
        return false;
    }
    if h.parse::<IpAddr>().is_ok() {
        return false;
    }
    h.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && lbl
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub fn extract_iocs_from_alert(raw: &Value) -> Vec<String> {
    let mut iocs = Vec::new();
    let mut seen = HashSet::new();
    let mut push_ioc = |val: String| {
        let low = val.trim().to_ascii_lowercase();
        if !low.is_empty() && seen.insert(low.clone()) {
            iocs.push(low);
        }
    };

    let raw_ip = extract_src_ip(raw);
    if !raw_ip.is_empty()
        && let Some(norm_ip) = normalize_lookup_ip(&raw_ip)
    {
        push_ioc(norm_ip);
    }

    for path in [
        &["syscheck", "md5_after"][..],
        &["syscheck", "sha1_after"][..],
        &["syscheck", "sha256_after"][..],
        &["data", "md5"][..],
        &["data", "sha1"][..],
        &["data", "sha256"][..],
        &["data", "hash"][..],
        &["data", "file", "hash"][..],
    ] {
        if let Some(val) = json_str(raw, path)
            && is_hex_hash(val)
        {
            push_ioc(val.to_owned());
        }
    }

    for path in [
        &["data", "dst_host"][..],
        &["data", "dns", "question", "name"][..],
        &["data", "domain"][..],
        &["data", "hostname"][..],
    ] {
        if let Some(val) = json_str(raw, path)
            && is_valid_domain_ioc(val)
        {
            push_ioc(val.to_owned());
        }
    }

    for path in [
        &["data", "url"][..],
        &["data", "uri"][..],
        &["data", "http", "url"][..],
    ] {
        if let Some(raw_url) = json_str(raw, path)
            && (raw_url.starts_with("http://") || raw_url.starts_with("https://"))
            && let Ok(parsed) = Url::parse(raw_url)
            && let Some(host) = parsed.host_str()
            && is_valid_domain_ioc(host)
        {
            push_ioc(host.to_owned());
        }
    }

    iocs
}
