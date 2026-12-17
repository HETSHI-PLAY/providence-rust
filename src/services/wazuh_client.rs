use std::collections::HashSet;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Client;
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

use crate::services::triage::models::{AlertWrapper, AppError, WazuhConfig, now_ms, random_hex};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestWazuhResult {
    pub ok: bool,
    pub latency_ms: i64,
    pub cluster_name: String,
    pub status: String,
    pub doc_count: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct QueryWazuhParams {
    pub since_iso: Option<String>,
    pub until_iso: Option<String>,
    pub inclusive_since: bool,
    pub size: usize,
    pub min_level: i64,
    pub max_level: i64,
    pub sort_order: String,
}

#[derive(Debug, Clone)]
pub struct QueryWazuhResult {
    pub total_hits: usize,
    pub hits: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchByIdsResult {
    pub ok: bool,
    pub total: usize,
    pub alerts: Vec<AlertWrapper>,
}

pub fn build_wazuh_index_url(base_url: &str, index_pattern: &str, suffix: &str) -> String {
    let clean_base = base_url.trim().trim_end_matches('/');
    let idx = {
        let trimmed = index_pattern.trim();
        if trimmed.is_empty() {
            "wazuh-alerts-*"
        } else {
            trimmed
        }
    };
    let encoded_idx = idx
        .split(',')
        .map(|part| utf8_percent_encode(part.trim(), NON_ALPHANUMERIC).to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!("{clean_base}/{encoded_idx}{suffix}")
}

fn build_auth_header(w: &WazuhConfig) -> Option<String> {
    let u = w.username.trim();
    let p = &w.password;
    if u.is_empty() && p.is_empty() {
        return None;
    }
    let creds = format!("{u}:{p}");
    Some(format!("Basic {}", BASE64.encode(creds.as_bytes())))
}

pub async fn request_json(
    url_str: &str,
    method: reqwest::Method,
    auth_header: Option<&str>,
    allow_self_signed: bool,
    timeout_ms: u64,
    body: Option<&Value>,
) -> Result<(u16, Option<Value>, String), AppError> {
    let parsed = Url::parse(url_str)
        .map_err(|_| AppError::with_status(500, format!("URL tidak valid: {url_str}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AppError::with_status(
            500,
            "Protokol URL harus http atau https",
        ));
    }

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(allow_self_signed)
        .connect_timeout(Duration::from_millis(timeout_ms.clamp(2_000, 10_000)))
        .timeout(Duration::from_millis(timeout_ms.max(1000)))
        .build()
        .map_err(|e| AppError::with_status(500, format!("HTTP client error: {e}")))?;

    let mut req = client.request(method, parsed.clone()).header("accept", "application/json");
    if let Some(auth) = auth_header {
        req = req.header("authorization", auth);
    }
    if let Some(json_body) = body {
        req = req.json(json_body);
    }

    let resp = req.send().await.map_err(|e| {
        if e.is_timeout() {
            AppError::with_status(
                504,
                format!("Timeout ({timeout_ms} ms) menghubungi {}", parsed.origin().ascii_serialization()),
            )
        } else {
            AppError::with_status(502, format!("Gagal menghubungi {}: {e}", parsed.origin().ascii_serialization()))
        }
    })?;

    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| AppError::with_status(502, format!("Gagal membaca respons HTTP: {e}")))?;
    let json_val: Option<Value> = if text.trim().is_empty() {
        None
    } else {
        serde_json::from_str(&text).ok()
    };

    if (200..300).contains(&status) {
        return Ok((status, json_val, text));
    }

    let detail = json_val
        .as_ref()
        .and_then(|j| {
            j.get("error")
                .and_then(|e| e.get("reason").and_then(Value::as_str).or_else(|| e.as_str()))
                .or_else(|| j.get("message").and_then(Value::as_str))
        })
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let snippet: String = text.chars().take(220).collect();
            if snippet.is_empty() {
                format!("HTTP {status}")
            } else {
                snippet
            }
        });

    Err(AppError::with_status(status, format!("HTTP {status}: {detail}")))
}

pub async fn test_wazuh_connection(w: &WazuhConfig) -> Result<TestWazuhResult, AppError> {
    let clean_base = w.url.trim().trim_end_matches('/');
    if clean_base.is_empty() {
        return Err(AppError::bad_request("Wazuh Indexer URL wajib diisi."));
    }
    let started = now_ms();
    let auth = build_auth_header(w);

    let level_query = json!({
        "range": {
            "rule.level": {
                "gte": w.min_rule_level,
                "lte": w.max_rule_level,
            }
        }
    });

    let mut doc_count: Option<u64> = None;
    let count_url = build_wazuh_index_url(clean_base, &w.index_pattern, "/_count");
    match request_json(
        &count_url,
        reqwest::Method::POST,
        auth.as_deref(),
        w.allow_self_signed,
        12_000,
        Some(&json!({ "query": level_query })),
    )
    .await
    {
        Ok((_, Some(j), _)) => {
            doc_count = j.get("count").and_then(Value::as_u64);
        }
        Ok(_) => {}
        Err(err) if err.status == 403 || err.status == 405 => {
            let search_url = build_wazuh_index_url(clean_base, &w.index_pattern, "/_search");
            let (_, search_json, _) = request_json(
                &search_url,
                reqwest::Method::POST,
                auth.as_deref(),
                w.allow_self_signed,
                12_000,
                Some(&json!({
                    "size": 0,
                    "track_total_hits": true,
                    "query": level_query
                })),
            )
            .await?;
            if let Some(total) = search_json.as_ref().and_then(|j| j.get("hits")).and_then(|h| h.get("total")) {
                doc_count = total
                    .as_u64()
                    .or_else(|| total.get("value").and_then(Value::as_u64));
            }
        }
        Err(err) => return Err(err),
    }

    let idx_label = if w.index_pattern.trim().is_empty() {
        "wazuh-alerts-*"
    } else {
        w.index_pattern.trim()
    };
    let mut cluster_name = format!("Wazuh Indexer ({idx_label})");
    let mut status = "read-only".to_owned();

    let health_url = format!("{clean_base}/_cluster/health");
    if let Ok((_, Some(info), _)) = request_json(
        &health_url,
        reqwest::Method::GET,
        auth.as_deref(),
        w.allow_self_signed,
        4_000,
        None,
    )
    .await
    {
        if let Some(name) = info
            .get("cluster_name")
            .and_then(Value::as_str)
            .or_else(|| info.get("name").and_then(Value::as_str))
        {
            cluster_name = name.to_owned();
        }
        if let Some(st) = info.get("status").and_then(Value::as_str) {
            status = st.to_owned();
        } else {
            status = "connected".to_owned();
        }
    }

    Ok(TestWazuhResult {
        ok: true,
        latency_ms: (now_ms() - started).max(0),
        cluster_name,
        status,
        doc_count,
    })
}

pub async fn query_wazuh_alerts(
    w: &WazuhConfig,
    params: QueryWazuhParams,
) -> Result<QueryWazuhResult, AppError> {
    if w.url.trim().is_empty() {
        return Err(AppError::bad_request("Wazuh Indexer URL belum dikonfigurasi."));
    }

    let mut filter = vec![json!({
        "range": {
            "rule.level": {
                "gte": params.min_level,
                "lte": params.max_level,
            }
        }
    })];

    if params.since_iso.is_some() || params.until_iso.is_some() {
        let mut ts_range = serde_json::Map::new();
        if let Some(since) = &params.since_iso {
            let key = if params.inclusive_since { "gte" } else { "gt" };
            ts_range.insert(key.into(), Value::String(since.clone()));
        }
        if let Some(until) = &params.until_iso {
            ts_range.insert("lte".into(), Value::String(until.clone()));
        }
        filter.push(json!({
            "range": {
                "@timestamp": Value::Object(ts_range)
            }
        }));
    }

    let order = if params.sort_order.eq_ignore_ascii_case("asc") {
        "asc"
    } else {
        "desc"
    };
    const WAZUH_PAGE_CHUNK: usize = 1000;
    let unlimited = params.size == 0;
    let target = if unlimited { usize::MAX } else { params.size };
    let url = build_wazuh_index_url(&w.url, &w.index_pattern, "/_search");
    let auth = build_auth_header(w);

    let mut total_hits: Option<usize> = None;
    let mut hits = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut search_after: Option<Vec<Value>> = None;

    loop {
        let page_limit = if unlimited {
            WAZUH_PAGE_CHUNK
        } else {
            target.saturating_sub(hits.len()).min(WAZUH_PAGE_CHUNK)
        };
        if page_limit == 0 {
            break;
        }

        let mut body = json!({
            "size": page_limit,
            "track_total_hits": true,
            "sort": [
                { "@timestamp": { "order": order } },
                { "_id": { "order": order } }
            ],
            "query": { "bool": { "filter": filter } }
        });
        if let Some(ref sa) = search_after
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("search_after".into(), Value::Array(sa.clone()));
        }

        let (_, resp_json, _) = request_json(
            &url,
            reqwest::Method::POST,
            auth.as_deref(),
            w.allow_self_signed,
            25_000,
            Some(&body),
        )
        .await?;

        let raw_hits = resp_json
            .as_ref()
            .and_then(|j| j.get("hits"))
            .and_then(|h| h.get("hits"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        if total_hits.is_none() {
            total_hits = resp_json
                .as_ref()
                .and_then(|j| j.get("hits"))
                .and_then(|h| h.get("total"))
                .and_then(|t| t.as_u64().or_else(|| t.get("value").and_then(Value::as_u64)))
                .map(|n| n as usize);
        }

        let raw_len = raw_hits.len();
        if raw_len == 0 {
            break;
        }

        let next_cursor = raw_hits
            .last()
            .and_then(|h| h.get("sort"))
            .and_then(Value::as_array)
            .filter(|arr| !arr.is_empty())
            .cloned();

        let mut added_in_page = 0usize;
        for hit in raw_hits {
            let src = hit.get("_source").cloned().unwrap_or_else(|| json!({}));
            let alert_id = hit
                .get("_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| src.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                .unwrap_or_else(|| random_hex(8));
            if seen_ids.insert(alert_id.clone()) {
                hits.push(AlertWrapper {
                    alert_id,
                    raw_wazuh_alert: src,
                });
                added_in_page += 1;
            }
            if !unlimited && hits.len() >= target {
                break;
            }
        }

        if (!unlimited && hits.len() >= target) || raw_len < page_limit || added_in_page == 0 {
            break;
        }
        match next_cursor {
            Some(sa) => search_after = Some(sa),
            None => break,
        }
    }

    let total_hits = total_hits.unwrap_or(hits.len());
    Ok(QueryWazuhResult { total_hits, hits })
}

#[derive(Debug, Clone)]
pub struct DiscoveredWazuhAgents {
    pub raw_alerts: Vec<Value>,
    pub direct_tenants: Vec<String>,
    pub group_labels: Vec<String>,
    pub agent_names: Vec<String>,
}

pub async fn discover_wazuh_tenants(w: &WazuhConfig) -> Result<DiscoveredWazuhAgents, AppError> {
    if w.url.trim().is_empty() {
        return Err(AppError::bad_request(
            "Wazuh Indexer URL belum dikonfigurasi.",
        ));
    }

    let body = json!({
        "size": 300,
        "sort": [{ "@timestamp": { "order": "desc" } }],
        "_source": ["agent.name", "agent.labels"]
    });
    let url = build_wazuh_index_url(&w.url, &w.index_pattern, "/_search");
    let auth = build_auth_header(w);
    let (_, resp_json, _) = request_json(
        &url,
        reqwest::Method::POST,
        auth.as_deref(),
        w.allow_self_signed,
        15_000,
        Some(&body),
    )
    .await?;

    let raw_hits = resp_json
        .as_ref()
        .and_then(|j| j.get("hits"))
        .and_then(|h| h.get("hits"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut raw_alerts = Vec::with_capacity(raw_hits.len());
    let mut direct_tenants = Vec::new();
    let mut group_labels = Vec::new();
    let mut agent_names = Vec::new();

    for hit in raw_hits {
        let src = hit.get("_source").cloned().unwrap_or_else(|| json!({}));
        let agent = src.get("agent").and_then(Value::as_object);
        let labels = agent.and_then(|a| a.get("labels")).and_then(Value::as_object);

        if let Some(t) = labels
            .and_then(|l| l.get("tenant"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "unassigned")
            && !direct_tenants.contains(&t)
        {
            direct_tenants.push(t);
        }

        if let Some(g) = labels
            .and_then(|l| l.get("group"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "default" && s != "unassigned")
            && !group_labels.contains(&g)
        {
            group_labels.push(g);
        }

        if let Some(name) = agent
            .and_then(|a| a.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let name_owned = name.to_owned();
            if !agent_names.contains(&name_owned) {
                agent_names.push(name_owned);
            }
        }

        raw_alerts.push(src);
    }

    Ok(DiscoveredWazuhAgents {
        raw_alerts,
        direct_tenants,
        group_labels,
        agent_names,
    })
}

pub async fn fetch_wazuh_by_ids(
    w: &WazuhConfig,
    ids: &[String],
) -> Result<FetchByIdsResult, AppError> {
    let mut clean_ids = Vec::new();
    for x in ids {
        let s = x.trim();
        if !s.is_empty() && !clean_ids.iter().any(|item| item == s) {
            clean_ids.push(s.to_owned());
            if clean_ids.len() >= 1000 {
                break;
            }
        }
    }
    if clean_ids.is_empty() {
        return Ok(FetchByIdsResult {
            ok: true,
            total: 0,
            alerts: Vec::new(),
        });
    }
    if w.url.trim().is_empty() {
        return Err(AppError::bad_request("Wazuh Indexer URL belum dikonfigurasi."));
    }

    let body = json!({
        "size": clean_ids.len(),
        "sort": [{ "@timestamp": { "order": "desc" } }],
        "query": {
            "bool": {
                "should": [
                    { "ids": { "values": clean_ids } },
                    { "terms": { "id.keyword": clean_ids } },
                    { "terms": { "id": clean_ids } }
                ],
                "minimum_should_match": 1
            }
        }
    });

    let url = build_wazuh_index_url(&w.url, &w.index_pattern, "/_search");
    let auth = build_auth_header(w);
    let (_, resp_json, _) = request_json(
        &url,
        reqwest::Method::POST,
        auth.as_deref(),
        w.allow_self_signed,
        25_000,
        Some(&body),
    )
    .await?;

    let raw_hits = resp_json
        .as_ref()
        .and_then(|j| j.get("hits"))
        .and_then(|h| h.get("hits"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let alerts: Vec<AlertWrapper> = raw_hits
        .into_iter()
        .map(|hit| {
            let src = hit.get("_source").cloned().unwrap_or_else(|| json!({}));
            let alert_id = hit
                .get("_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| src.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                .unwrap_or_default();
            AlertWrapper {
                alert_id,
                raw_wazuh_alert: src,
            }
        })
        .collect();

    Ok(FetchByIdsResult {
        ok: true,
        total: alerts.len(),
        alerts,
    })
}

pub async fn fetch_wazuh_samples_by_rule_id(
    w: &WazuhConfig,
    rule_id: &str,
    size: usize,
) -> Result<Vec<AlertWrapper>, AppError> {
    if w.url.trim().is_empty() || rule_id.trim().is_empty() {
        return Ok(Vec::new());
    }
    let rid = rule_id.trim();
    let limit = size.clamp(1, 25);
    let body = json!({
        "size": limit,
        "sort": [{ "@timestamp": { "order": "desc" } }],
        "query": {
            "bool": {
                "should": [
                    { "term": { "rule.id": rid } },
                    { "term": { "rule.id.keyword": rid } }
                ],
                "minimum_should_match": 1
            }
        }
    });

    let url = build_wazuh_index_url(&w.url, &w.index_pattern, "/_search");
    let auth = build_auth_header(w);
    let (_, resp_json, _) = request_json(
        &url,
        reqwest::Method::POST,
        auth.as_deref(),
        w.allow_self_signed,
        15_000,
        Some(&body),
    )
    .await?;

    let raw_hits = resp_json
        .as_ref()
        .and_then(|j| j.get("hits"))
        .and_then(|h| h.get("hits"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    Ok(raw_hits
        .into_iter()
        .map(|hit| {
            let src = hit.get("_source").cloned().unwrap_or_else(|| json!({}));
            let alert_id = hit
                .get("_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| src.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                .unwrap_or_default();
            AlertWrapper {
                alert_id,
                raw_wazuh_alert: src,
            }
        })
        .collect())
}
